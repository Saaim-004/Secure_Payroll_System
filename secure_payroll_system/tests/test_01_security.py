"""Cryptographic building blocks: bcrypt, OTP, AES-GCM, RSA-OAEP, RSA-PSS, HMAC."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (puts the project root on sys.path)
import security
from config import Settings
from security import (DecryptionError, KeyStore, KeyStoreError, RecordCipher,
                      canonical_json, derive_session_keys)

_tmp = tempfile.TemporaryDirectory(prefix="payroll-keys-", ignore_cleanup_errors=True)
SETTINGS = Settings(root=Path(_tmp.name), rsa_key_bits=2048, bcrypt_rounds=4)
KeyStore.initialise(SETTINGS)
STORE = KeyStore.load(SETTINGS)


def tearDownModule() -> None:
    _tmp.cleanup()


class PasswordHashingTests(unittest.TestCase):
    def test_hash_is_bcrypt_and_not_plaintext(self):
        hashed = security.hash_password("Correct#Horse9", rounds=4)
        self.assertTrue(hashed.startswith("$2b$"))
        self.assertNotIn("Correct#Horse9", hashed)
        self.assertEqual(len(hashed), 60)

    def test_unique_salt_per_password(self):
        first = security.hash_password("Same#Password1", rounds=4)
        second = security.hash_password("Same#Password1", rounds=4)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first[:29], second[:29])     # the salt portion differs

    def test_verify_accepts_correct_and_rejects_wrong(self):
        hashed = security.hash_password("Correct#Horse9", rounds=4)
        self.assertTrue(security.verify_password("Correct#Horse9", hashed))
        self.assertFalse(security.verify_password("correct#horse9", hashed))
        self.assertFalse(security.verify_password("", hashed))

    def test_verify_never_raises_on_bad_input(self):
        self.assertFalse(security.verify_password("x", "not-a-bcrypt-hash"))
        self.assertFalse(security.verify_password("x" * 100, security.hash_password("a1", 4)))

    def test_over_long_password_is_refused_not_truncated(self):
        with self.assertRaises(ValueError):
            security.hash_password("a" * 73, rounds=4)


class OtpTests(unittest.TestCase):
    def test_otp_is_six_digits(self):
        for _ in range(300):
            code = security.generate_otp(6)
            self.assertEqual(len(code), 6)
            self.assertTrue(code.isdigit())

    def test_otp_values_vary(self):
        self.assertGreater(len({security.generate_otp(6) for _ in range(200)}), 150)

    def test_otp_hash_is_keyed_and_verifiable(self):
        key, salt = os.urandom(32), os.urandom(16)
        digest = security.hash_otp("123456", salt, key)
        self.assertNotIn("123456", digest)
        self.assertTrue(security.verify_otp("123456", salt, digest, key))
        self.assertFalse(security.verify_otp("123457", salt, digest, key))
        self.assertFalse(security.verify_otp("123456", salt, digest, os.urandom(32)))

    def test_malformed_otp_is_rejected(self):
        key, salt = os.urandom(32), os.urandom(16)
        digest = security.hash_otp("123456", salt, key)
        for bad in (None, 123456, "12345a", "", ["123456"]):
            self.assertFalse(security.verify_otp(bad, salt, digest, key))


class AesGcmTests(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(32)

    def test_round_trip(self):
        token = security.encrypt_field(self.key, "00000-1234567-1", "employees.cnic:1")
        self.assertTrue(token.startswith("gcm1:"))
        self.assertNotIn("1234567", token)
        self.assertEqual(security.decrypt_field(self.key, token, "employees.cnic:1"),
                         "00000-1234567-1")

    def test_fresh_nonce_gives_different_ciphertext(self):
        tokens = {security.encrypt_field(self.key, "185000.00", "aad") for _ in range(50)}
        self.assertEqual(len(tokens), 50)

    def test_wrong_key_is_rejected(self):
        token = security.encrypt_field(self.key, "secret", "aad")
        with self.assertRaises(DecryptionError):
            security.decrypt_field(os.urandom(32), token, "aad")

    def test_ciphertext_is_bound_to_its_row(self):
        token = security.encrypt_field(self.key, "185000.00", "salary_records.net_salary:1:1")
        with self.assertRaises(DecryptionError):
            security.decrypt_field(self.key, token, "salary_records.net_salary:1:2")

    def test_modified_ciphertext_is_rejected(self):
        blob = bytearray(security.aes_gcm_encrypt(self.key, b"185000.00", b"aad"))
        blob[-1] ^= 0x01
        with self.assertRaises(DecryptionError):
            security.aes_gcm_decrypt(self.key, bytes(blob), b"aad")

    def test_non_tokens_are_rejected(self):
        for bad in ("185000.00", "gcm1:@@@", "gcm1:", None, 5):
            with self.assertRaises(DecryptionError):
                security.decrypt_field(self.key, bad, "aad")


class RsaTests(unittest.TestCase):
    def test_oaep_wrap_and_unwrap(self):
        key = security.generate_rsa_private_key(2048)
        secret = os.urandom(32)
        wrapped = security.rsa_oaep_encrypt(key.public_key(), secret)
        self.assertNotIn(secret, wrapped)
        self.assertEqual(security.rsa_oaep_decrypt(key, wrapped), secret)

    def test_oaep_is_randomised(self):
        key = security.generate_rsa_private_key(2048)
        secret = os.urandom(32)
        self.assertNotEqual(security.rsa_oaep_encrypt(key.public_key(), secret),
                            security.rsa_oaep_encrypt(key.public_key(), secret))

    def test_oaep_wrong_private_key_fails(self):
        wrapped = security.rsa_oaep_encrypt(
            security.generate_rsa_private_key(2048).public_key(), os.urandom(32))
        with self.assertRaises(DecryptionError):
            security.rsa_oaep_decrypt(security.generate_rsa_private_key(2048), wrapped)

    def test_pss_signature_generation_and_verification(self):
        document = {"employee_id": 1, "net_salary": "173900.00"}
        signature = STORE.sign_document(document)
        self.assertEqual(len(security.b64d(signature)), 256)       # RSA-2048 signature
        self.assertTrue(STORE.verify_document(document, signature))
        self.assertTrue(security.verify_signed_document(STORE.signing_public_key, document,
                                                        signature))

    def test_pss_detects_modified_document(self):
        document = {"employee_id": 1, "net_salary": "173900.00"}
        signature = STORE.sign_document(document)
        self.assertFalse(STORE.verify_document({**document, "net_salary": "999999.00"},
                                               signature))

    def test_pss_detects_invalid_signature(self):
        document = {"employee_id": 1, "net_salary": "173900.00"}
        signature = bytearray(security.b64d(STORE.sign_document(document)))
        signature[10] ^= 0xFF
        self.assertFalse(STORE.verify_document(document, security.b64e(bytes(signature))))
        for bad in ("", "not base64 !!", None, security.b64e(b"short")):
            self.assertFalse(STORE.verify_document(document, bad))

    def test_pss_rejects_other_key(self):
        document = {"a": 1}
        other = security.generate_rsa_private_key(2048).public_key()
        self.assertFalse(security.verify_signed_document(other, document,
                                                         STORE.sign_document(document)))


class KeyStoreTests(unittest.TestCase):
    def test_symmetric_keys_are_stored_only_wrapped(self):
        raw_keys = (STORE._data_key, STORE._integrity_key)
        for path in SETTINGS.keys_dir.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                for key in raw_keys:
                    self.assertNotIn(key, content, f"raw key found in {path.name}")
        wrapped = KeyStore.wrapped_path(SETTINGS, "data_key").read_bytes()
        self.assertEqual(len(wrapped), 256)                        # RSA-2048 OAEP block

    def test_field_encryption_through_key_store(self):
        token = STORE.encrypt_field("PK00LABS0000000000000001", "employees.bank_account:7")
        self.assertEqual(STORE.decrypt_field(token, "employees.bank_account:7"),
                         "PK00LABS0000000000000001")

    def test_reloading_gives_the_same_keys(self):
        again = KeyStore.load(SETTINGS)
        token = STORE.encrypt_field("value", "aad")
        self.assertEqual(again.decrypt_field(token, "aad"), "value")
        self.assertEqual(again.signing_fingerprint, STORE.signing_fingerprint)

    def test_initialise_never_overwrites_existing_keys(self):
        before = KeyStore.private_path(SETTINGS, "kek").read_bytes()
        self.assertFalse(KeyStore.initialise(SETTINGS))
        self.assertEqual(KeyStore.private_path(SETTINGS, "kek").read_bytes(), before)

    def test_incomplete_key_directory_is_reported(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            settings = Settings(root=Path(tmp), rsa_key_bits=2048)
            KeyStore.initialise(settings)
            KeyStore.wrapped_path(settings, "data_key").unlink()
            with self.assertRaises(KeyStoreError):
                KeyStore.initialise(settings)
            with self.assertRaises(KeyStoreError):
                KeyStore.load(settings)

    def test_passphrase_protected_private_keys(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            settings = Settings(root=Path(tmp), rsa_key_bits=2048,
                                key_passphrase="lab passphrase 123")
            KeyStore.initialise(settings)
            pem = KeyStore.private_path(settings, "signing").read_text()
            self.assertIn("ENCRYPTED PRIVATE KEY", pem)
            KeyStore.load(settings)                                  # correct passphrase
            with self.assertRaises(KeyStoreError):
                KeyStore.load(settings.with_overrides(key_passphrase="wrong"))
            with self.assertRaises(KeyStoreError):
                KeyStore.load(settings.with_overrides(key_passphrase=None))

    def test_subkeys_are_independent(self):
        self.assertNotEqual(STORE.subkey("otp-hash"), STORE.subkey("audit-chain"))
        self.assertNotEqual(STORE.subkey("salary-record-hmac"), STORE._integrity_key)
        self.assertNotEqual(STORE._data_key, STORE._integrity_key)


class IntegrityPrimitiveTests(unittest.TestCase):
    def test_canonical_json_is_order_independent(self):
        self.assertEqual(canonical_json({"b": 1, "a": "x"}), canonical_json({"a": "x", "b": 1}))
        self.assertEqual(canonical_json({"b": 1, "a": "x"}), b'{"a":"x","b":1}')

    def test_record_hmac_changes_with_any_field(self):
        payload = {"employee_id": 1, "payroll_month": "2026-11", "net_salary": "100.00"}
        mac = STORE.record_hmac(payload)
        self.assertEqual(len(mac), 64)
        self.assertTrue(STORE.verify_record_hmac(payload, mac))
        for key, value in (("employee_id", 2), ("payroll_month", "2026-12"),
                           ("net_salary", "100.01")):
            self.assertFalse(STORE.verify_record_hmac({**payload, key: value}, mac))
        self.assertFalse(STORE.verify_record_hmac(payload, None))


class SessionCipherTests(unittest.TestCase):
    def _pair(self):
        secret, cn, sn, sid = os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(8)
        c2s, s2c = derive_session_keys(secret, cn, sn)
        self.assertNotEqual(c2s, s2c)
        return RecordCipher(c2s, b"C2S\x00", sid), RecordCipher(c2s, b"C2S\x00", sid)

    def test_round_trip_in_order(self):
        sender, receiver = self._pair()
        for message in (b"first", b"second", b"third"):
            self.assertEqual(receiver.open(sender.seal(message)), message)

    def test_replayed_message_is_rejected(self):
        sender, receiver = self._pair()
        frame = sender.seal(b"approve payroll")
        self.assertEqual(receiver.open(frame), b"approve payroll")
        with self.assertRaises(DecryptionError):
            receiver.open(frame)

    def test_reordered_message_is_rejected(self):
        sender, receiver = self._pair()
        first, second = sender.seal(b"one"), sender.seal(b"two")
        with self.assertRaises(DecryptionError):
            receiver.open(second)
        self.assertEqual(receiver.open(first), b"one")

    def test_session_keys_depend_on_nonces(self):
        secret = os.urandom(32)
        self.assertNotEqual(derive_session_keys(secret, b"a" * 16, b"b" * 16),
                            derive_session_keys(secret, b"a" * 16, b"c" * 16))


if __name__ == "__main__":
    unittest.main()
