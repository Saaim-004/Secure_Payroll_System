"""security.py - every cryptographic operation used by the Secure Payroll System.

Design rules followed in this module
------------------------------------
* No home-made cryptography: bcrypt comes from the ``bcrypt`` package and all
  AES / RSA / HMAC / HKDF primitives come from ``cryptography`` (OpenSSL).
* AES is always AES-256-GCM (authenticated encryption) with a fresh random
  96-bit nonce per message, so a modified ciphertext is rejected, never
  silently decrypted to garbage.
* RSA is used with modern padding only: OAEP(SHA-256) for key wrapping and
  key transport, PSS(SHA-256) for signatures.
* Keys are separated by purpose (key-encryption, transport, signing) and the
  symmetric keys never touch the SQLite database - they live RSA-wrapped under
  ``keys/wrapped/``.

Key hierarchy
-------------
    kek RSA key pair  --OAEP wraps-->  AES-256 data key      (field encryption)
                      --OAEP wraps-->  integrity master key  --HKDF--> HMAC keys
    transport RSA key pair  : RSA-OAEP transport of per-connection session keys
    signing RSA key pair    : RSA-PSS signature on approved payroll and slips
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
from pathlib import Path
from typing import Any

import bcrypt
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FIELD_TOKEN_PREFIX = "gcm1:"          # marks an AES-256-GCM encrypted column
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
FIELD_CIPHER_NAME = "AES-256-GCM"
AES_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
BCRYPT_MAX_BYTES = 72


class SecurityError(Exception):
    """Base class for cryptographic failures."""


class DecryptionError(SecurityError):
    """Ciphertext failed authentication (wrong key, wrong context or tampering)."""


class KeyStoreError(SecurityError):
    """Key material is missing, inconsistent or cannot be unlocked."""


# ------------------------------------------------------------ encoding -----
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("base64 value must be text")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64 value") from exc


def canonical_json(obj: Any) -> bytes:
    """Deterministic byte representation used for HMACs and signatures.

    Sorted keys and fixed separators guarantee that the same logical record
    always serialises to exactly the same bytes on the server and the client.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------- passwords -----
def hash_password(password: str, rounds: int = 12) -> str:
    """Return a bcrypt hash. bcrypt generates a unique random salt per call."""
    raw = password.encode("utf-8")
    if len(raw) > BCRYPT_MAX_BYTES:
        raise ValueError("password exceeds bcrypt's 72-byte limit")
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time bcrypt verification; never raises on malformed input."""
    try:
        raw = password.encode("utf-8")
        if len(raw) > BCRYPT_MAX_BYTES:
            return False
        return bcrypt.checkpw(raw, stored_hash.encode("ascii"))
    except (ValueError, TypeError, AttributeError, UnicodeError):
        return False


# ----------------------------------------------------------------- OTP -----
def generate_otp(digits: int = 6) -> str:
    """Six-digit one-time password from the OS CSPRNG (``secrets``)."""
    return f"{secrets.randbelow(10 ** digits):0{digits}d}"


def hash_otp(otp: str, salt: bytes, key: bytes) -> str:
    """Keyed hash of an OTP.

    A six-digit code has only 10^6 values, so a plain or merely salted hash
    could be brute-forced by anyone who reads the database. Using HMAC with a
    key that is stored outside the database removes that attack.
    """
    return hmac.new(key, salt + otp.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_otp(otp: Any, salt: bytes, expected_hash: str, key: bytes) -> bool:
    if not isinstance(otp, str) or not otp.isdigit():
        return False
    return hmac.compare_digest(hash_otp(otp, salt, key), expected_hash)


# ------------------------------------------------------------- AES-GCM -----
def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return ``nonce || ciphertext || tag`` using a fresh random nonce."""
    nonce = os.urandom(GCM_NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < GCM_NONCE_BYTES + 16:
        raise DecryptionError("ciphertext is too short")
    nonce, ciphertext = blob[:GCM_NONCE_BYTES], blob[GCM_NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("AES-GCM authentication failed") from exc


def encrypt_field(key: bytes, plaintext: str, aad: str) -> str:
    """Encrypt one database column value.

    ``aad`` binds the ciphertext to its table, column and row. Copying an
    encrypted salary from one employee's row into another therefore fails
    authentication even though the ciphertext itself is genuine.
    """
    blob = aes_gcm_encrypt(key, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return FIELD_TOKEN_PREFIX + b64e(blob)


def decrypt_field(key: bytes, token: Any, aad: str) -> str:
    if not isinstance(token, str) or not token.startswith(FIELD_TOKEN_PREFIX):
        raise DecryptionError("value is not an AES-GCM token")
    try:
        blob = b64d(token[len(FIELD_TOKEN_PREFIX):])
    except ValueError as exc:
        raise DecryptionError("ciphertext is not valid base64") from exc
    try:
        return aes_gcm_decrypt(key, blob, aad.encode("utf-8")).decode("utf-8")
    except UnicodeDecodeError as exc:  # pragma: no cover - defensive
        raise DecryptionError("decrypted value is not valid text") from exc


def field_aad(table: str, column: str, *row_ids) -> str:
    """Associated data that ties a ciphertext to one table, column and row."""
    return f"{table}.{column}:" + ":".join(str(part) for part in row_ids)


def is_encrypted_token(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(FIELD_TOKEN_PREFIX)


# ---------------------------------------------------------------- HMAC -----
def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# ----------------------------------------------------------------- RSA -----
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                       salt_length=hashes.SHA256.digest_size)


def generate_rsa_private_key(bits: int = 3072) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def rsa_oaep_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(data, _OAEP)


def rsa_oaep_decrypt(private_key, data: bytes) -> bytes:
    try:
        return private_key.decrypt(data, _OAEP)
    except ValueError as exc:
        raise DecryptionError("RSA-OAEP decryption failed") from exc


def rsa_pss_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(data, _pss(), hashes.SHA256())


def rsa_pss_verify(public_key, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def public_key_to_pem(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def private_key_to_pem(private_key, passphrase: str | None) -> bytes:
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()
    return private_key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8, encryption)


def load_public_key(path: Path):
    try:
        return serialization.load_pem_public_key(Path(path).read_bytes())
    except FileNotFoundError as exc:
        raise KeyStoreError(f"public key not found: {path}") from exc
    except ValueError as exc:
        raise KeyStoreError(f"public key file is not valid PEM: {path}") from exc


def load_public_key_pem(pem: str | bytes):
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    return serialization.load_pem_public_key(data)


def public_key_fingerprint(public_key) -> str:
    """SHA-256 fingerprint of the DER-encoded public key (for key pinning)."""
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(der).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def verify_signed_document(public_key, document: dict, signature_b64: Any) -> bool:
    """Verify an RSA-PSS signature over the canonical JSON of ``document``."""
    try:
        signature = b64d(signature_b64)
    except ValueError:
        return False
    return rsa_pss_verify(public_key, canonical_json(document), signature)


# ----------------------------------------------- transport session keys ----
def derive_session_keys(secret: bytes, client_nonce: bytes,
                        server_nonce: bytes) -> tuple[bytes, bytes]:
    """Derive two independent AES-256 keys (client->server, server->client).

    Separate keys per direction mean a captured message can never be
    reflected back to its sender, and each direction keeps its own counter.
    """
    material = HKDF(algorithm=hashes.SHA256(), length=2 * AES_KEY_BYTES,
                    salt=client_nonce + server_nonce,
                    info=b"secure-payroll/v1 session keys").derive(secret)
    return material[:AES_KEY_BYTES], material[AES_KEY_BYTES:]


class RecordCipher:
    """AES-256-GCM protection for one direction of a socket session.

    The nonce is ``direction prefix (4 bytes) || message counter (8 bytes)``.
    A counter never repeats under one key, which satisfies GCM's nonce rule,
    and because the receiver insists on the next expected counter, replayed,
    dropped or re-ordered messages fail authentication.
    """

    def __init__(self, key: bytes, direction: bytes, session_id: bytes):
        if len(key) != AES_KEY_BYTES or len(direction) != 4:
            raise ValueError("invalid record cipher parameters")
        self._aead = AESGCM(key)
        self._direction = direction
        self._session_id = session_id
        self._counter = 0

    def _nonce_and_aad(self) -> tuple[bytes, bytes]:
        counter = struct.pack(">Q", self._counter)
        return self._direction + counter, b"SPS1" + self._session_id + counter

    def seal(self, plaintext: bytes) -> bytes:
        nonce, aad = self._nonce_and_aad()
        self._counter += 1
        return self._aead.encrypt(nonce, plaintext, aad)

    def open(self, ciphertext: bytes) -> bytes:
        nonce, aad = self._nonce_and_aad()
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise DecryptionError("message authentication failed") from exc
        self._counter += 1
        return plaintext


# ------------------------------------------------------------ key store ----
class KeyStore:
    """Generates, stores and loads all server key material.

    Private keys are written as PKCS#8 PEM under ``keys/private``. When the
    environment variable ``PAYROLL_KEY_PASSPHRASE`` is set they are encrypted
    with it; otherwise they are stored unencrypted (acceptable only for the
    laboratory - see README, Security limitations).
    """

    KEY_NAMES = ("kek", "transport", "signing")
    WRAPPED_NAMES = ("data_key", "integrity_key")

    def __init__(self, private_keys: dict, data_key: bytes, integrity_key: bytes):
        self._private = private_keys
        self._data_key = data_key
        self._integrity_key = integrity_key
        self._subkeys: dict[str, bytes] = {}

    # ---- file locations ----------------------------------------------------
    @staticmethod
    def private_path(settings, name: str) -> Path:
        return settings.private_keys_dir / f"{name}_private.pem"

    @staticmethod
    def public_path(settings, name: str) -> Path:
        return settings.public_keys_dir / f"{name}_public.pem"

    @staticmethod
    def wrapped_path(settings, name: str) -> Path:
        return settings.wrapped_keys_dir / f"{name}.wrapped"

    @classmethod
    def exists(cls, settings) -> bool:
        files = [cls.private_path(settings, n) for n in cls.KEY_NAMES]
        files += [cls.wrapped_path(settings, n) for n in cls.WRAPPED_NAMES]
        return all(path.exists() for path in files)

    # ---- creation ------------------------------------------------------------
    @classmethod
    def initialise(cls, settings) -> bool:
        """Create key material if (and only if) none exists.

        Existing keys are never overwritten: regenerating the key-encryption
        key would make every encrypted column permanently unreadable. A
        half-initialised key directory is reported instead of being repaired
        automatically.
        """
        settings.ensure_directories()
        files = [cls.private_path(settings, n) for n in cls.KEY_NAMES]
        files += [cls.wrapped_path(settings, n) for n in cls.WRAPPED_NAMES]
        present = [path for path in files if path.exists()]
        if len(present) == len(files):
            return False
        if present:
            raise KeyStoreError(
                "Key directory is incomplete (some key files are missing). Refusing to "
                "regenerate keys automatically; restore the missing files or run "
                "'python seed_data.py --reset' to start from an empty laboratory.")

        private = {name: generate_rsa_private_key(settings.rsa_key_bits)
                   for name in cls.KEY_NAMES}
        for name, key in private.items():
            cls._write_private(cls.private_path(settings, name),
                               private_key_to_pem(key, settings.key_passphrase))
            cls.public_path(settings, name).write_bytes(public_key_to_pem(key.public_key()))

        kek_public = private["kek"].public_key()
        for name in cls.WRAPPED_NAMES:
            symmetric_key = os.urandom(AES_KEY_BYTES)          # CSPRNG
            cls.wrapped_path(settings, name).write_bytes(
                rsa_oaep_encrypt(kek_public, symmetric_key))   # RSA-OAEP key wrap
        return True

    @staticmethod
    def _write_private(path: Path, pem: bytes) -> None:
        path.write_bytes(pem)
        try:
            os.chmod(path, 0o600)   # owner-only on POSIX; best effort on Windows
        except OSError:             # pragma: no cover - platform dependent
            pass

    # ---- loading -------------------------------------------------------------
    @classmethod
    def load(cls, settings) -> "KeyStore":
        if not cls.exists(settings):
            raise KeyStoreError(
                "Cryptographic keys have not been generated. Run 'python seed_data.py' first.")
        passphrase = settings.key_passphrase.encode("utf-8") if settings.key_passphrase else None
        private = {}
        for name in cls.KEY_NAMES:
            try:
                private[name] = serialization.load_pem_private_key(
                    cls.private_path(settings, name).read_bytes(), password=passphrase)
            except (ValueError, TypeError) as exc:
                raise KeyStoreError(
                    f"Cannot unlock the {name} private key. Check that PAYROLL_KEY_PASSPHRASE "
                    "matches the passphrase used when the keys were generated.") from exc
        unwrapped = {}
        for name in cls.WRAPPED_NAMES:
            try:
                key = rsa_oaep_decrypt(private["kek"],
                                       cls.wrapped_path(settings, name).read_bytes())
            except DecryptionError as exc:
                raise KeyStoreError(f"Cannot unwrap {name}: wrong key-encryption key "
                                    "or corrupted file.") from exc
            if len(key) != AES_KEY_BYTES:
                raise KeyStoreError(f"Unwrapped {name} has an unexpected length.")
            unwrapped[name] = key
        return cls(private, unwrapped["data_key"], unwrapped["integrity_key"])

    # ---- symmetric operations ------------------------------------------------
    def subkey(self, purpose: str) -> bytes:
        """Derive an independent key per purpose from the integrity master key."""
        if purpose not in self._subkeys:
            self._subkeys[purpose] = HKDF(
                algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=None,
                info=("secure-payroll/v1/" + purpose).encode("ascii"),
            ).derive(self._integrity_key)
        return self._subkeys[purpose]

    def encrypt_field(self, plaintext: str, aad: str) -> str:
        return encrypt_field(self._data_key, plaintext, aad)

    def decrypt_field(self, token: Any, aad: str) -> str:
        return decrypt_field(self._data_key, token, aad)

    def record_hmac(self, payload: dict) -> str:
        """HMAC-SHA256 over the canonical form of a salary record."""
        return hmac_sha256_hex(self.subkey("salary-record-hmac"), canonical_json(payload))

    def verify_record_hmac(self, payload: dict, expected: Any) -> bool:
        return constant_time_equal(self.record_hmac(payload), expected)

    # ---- asymmetric operations -----------------------------------------------
    @property
    def transport_private_key(self):
        return self._private["transport"]

    @property
    def signing_public_key(self):
        return self._private["signing"].public_key()

    @property
    def signing_fingerprint(self) -> str:
        return public_key_fingerprint(self.signing_public_key)

    def signing_public_pem(self) -> str:
        return public_key_to_pem(self.signing_public_key).decode("ascii")

    def sign_document(self, document: dict) -> str:
        """RSA-PSS(SHA-256) signature over canonical JSON, base64 encoded."""
        return b64e(rsa_pss_sign(self._private["signing"], canonical_json(document)))

    def verify_document(self, document: dict, signature_b64: Any) -> bool:
        return verify_signed_document(self.signing_public_key, document, signature_b64)


def _main(argv: list[str]) -> int:
    """``python security.py --init-keys`` generates key material only."""
    from config import load_settings

    if "--init-keys" not in argv:
        print("Usage: python security.py --init-keys")
        return 2
    settings = load_settings()
    created = KeyStore.initialise(settings)
    store = KeyStore.load(settings)
    print("Key material generated." if created else "Key material already present (unchanged).")
    print(f"Signing key fingerprint (SHA-256): {store.signing_fingerprint}")
    print(f"Private keys: {settings.private_keys_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
