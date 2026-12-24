"""Socket transport: framing, encrypted sessions and the plaintext lab mode."""
from __future__ import annotations

import json
import socket
import struct
import time
import unittest

from tests.base import LabTestCase
from tests.helpers import (DEMO_PASSWORDS, EMPLOYEE_USER, FINANCE_USER, MODE_PLAINTEXT,
                           MODE_SECURE, PayrollClient)
from demo import TapProxy
from protocol import HandshakeError, ProtocolError, client_handshake, recv_frame, send_frame
from security import generate_rsa_private_key, load_public_key

PASSWORD = DEMO_PASSWORDS["EMPLOYEE"]


class TransportTestCase(LabTestCase):
    lab_options = {"plaintext_lab": True}

    def _keys(self):
        keys = self.lab.settings.public_keys_dir
        return (load_public_key(keys / "transport_public.pem"),
                load_public_key(keys / "signing_public.pem"))

    def _session_through_tap(self, mode: str) -> tuple[bytes, dict]:
        """Login + salary slip through a recording relay; returns wire bytes."""
        port = self.lab.server.port if mode == MODE_SECURE else self.lab.server.lab_port
        tap = TapProxy(port)
        transport_key, signing_key = self._keys()
        client = PayrollClient("127.0.0.1", tap.port, mode=mode,
                               transport_public_key=transport_key,
                               signing_public_key=signing_key, timeout=10)
        client.connect()
        client.login(EMPLOYEE_USER, PASSWORD)
        slip = client.request("my_slip", month=self.lab.signed_month)
        client.close()
        time.sleep(0.2)
        tap.close()
        return tap.stream, slip


class EncryptedCommunicationTests(TransportTestCase):
    def test_encrypted_session_hides_credentials_and_salary_data(self):
        wire, slip = self._session_through_tap(MODE_SECURE)
        self.assertGreater(len(wire), 500)
        for secret in (PASSWORD, EMPLOYEE_USER, "net_salary", "my_slip", "login",
                       slip["slip"]["net_salary"], slip["slip"]["employee_name"],
                       slip["signature"][:40]):
            self.assertNotIn(secret.encode(), wire, f"{secret!r} visible on the wire")
        self.assertTrue(slip["slip"]["net_salary"])                # and it still worked

    def test_plaintext_lab_mode_exposes_them(self):
        wire, slip = self._session_through_tap(MODE_PLAINTEXT)
        for secret in (PASSWORD, EMPLOYEE_USER, "net_salary", slip["slip"]["net_salary"]):
            self.assertIn(secret.encode(), wire)

    def test_otp_is_not_visible_on_an_encrypted_session(self):
        tap = TapProxy(self.lab.server.port)
        transport_key, signing_key = self._keys()
        client = PayrollClient("127.0.0.1", tap.port, transport_public_key=transport_key,
                               signing_public_key=signing_key, timeout=10)
        client.connect()
        client.login(FINANCE_USER, DEMO_PASSWORDS["FINANCE"])
        code = self.lab.inbox.latest(FINANCE_USER)
        client.verify_otp(code)
        client.close()
        time.sleep(0.2)
        tap.close()
        self.assertNotIn(DEMO_PASSWORDS["FINANCE"].encode(), tap.stream)
        self.assertNotIn(b"verify_otp", tap.stream)
        self.assertNotIn(b'"otp"', tap.stream)

    def test_two_sessions_never_produce_the_same_ciphertext(self):
        first, _ = self._session_through_tap(MODE_SECURE)
        second, _ = self._session_through_tap(MODE_SECURE)
        self.assertNotEqual(first[600:], second[600:])

    def test_default_port_refuses_plaintext_sessions(self):
        client = PayrollClient("127.0.0.1", self.lab.server.port, mode=MODE_PLAINTEXT)
        with self.assertRaises(HandshakeError):
            client.connect()

    def test_lab_port_refuses_to_pretend_it_is_secure(self):
        transport_key, _ = self._keys()
        client = PayrollClient("127.0.0.1", self.lab.server.lab_port, mode=MODE_SECURE,
                               transport_public_key=transport_key)
        with self.assertRaises(HandshakeError):
            client.connect()

    def test_client_detects_a_server_without_the_pinned_private_key(self):
        """A client pinned to a different key must not complete the handshake."""
        wrong_key = generate_rsa_private_key(2048).public_key()
        client = PayrollClient("127.0.0.1", self.lab.server.port, mode=MODE_SECURE,
                               transport_public_key=wrong_key, timeout=5)
        with self.assertRaises((HandshakeError, ProtocolError, OSError)):
            client.connect()
        self.assertFalse(client.connected)

    def test_secure_mode_requires_a_pinned_key(self):
        client = PayrollClient("127.0.0.1", self.lab.server.port, mode=MODE_SECURE)
        with self.assertRaises(HandshakeError):
            client.connect()


class MessageIntegrityTests(TransportTestCase):
    def _raw_secure_channel(self):
        sock = socket.create_connection(("127.0.0.1", self.lab.server.port), timeout=5)
        channel = client_handshake(sock, mode=MODE_SECURE,
                                   transport_public_key=self._keys()[0], max_frame=1 << 20)
        return sock, channel

    def _expect_disconnect(self, sock: socket.socket) -> None:
        sock.settimeout(5)
        with self.assertRaises((ProtocolError, OSError)):
            recv_frame(sock, 1 << 20)
            recv_frame(sock, 1 << 20)
        sock.close()

    def test_modified_ciphertext_is_rejected(self):
        sock, channel = self._raw_secure_channel()
        frame = bytearray(channel._send.seal(json.dumps(
            {"id": 1, "action": "ping", "params": {}}).encode()))
        frame[5] ^= 0x01                                         # flip one bit in transit
        send_frame(sock, bytes(frame), 1 << 20)
        self._expect_disconnect(sock)
        time.sleep(0.2)
        errors = self.lab.audit_actions("PROTOCOL_ERROR", "FAILED")
        self.assertTrue(any("authentication failed" in e["description"] for e in errors))

    def test_replayed_frame_is_rejected(self):
        sock, channel = self._raw_secure_channel()
        frame = channel._send.seal(json.dumps(
            {"id": 1, "action": "ping", "params": {}}).encode())
        send_frame(sock, frame, 1 << 20)
        self.assertTrue(channel.recv()["ok"])
        send_frame(sock, frame, 1 << 20)                          # replay the same bytes
        self._expect_disconnect(sock)

    def test_plaintext_injected_into_a_secure_session_is_rejected(self):
        sock, _channel = self._raw_secure_channel()
        send_frame(sock, b'{"id":1,"action":"ping","params":{}}', 1 << 20)
        self._expect_disconnect(sock)

    def test_oversized_and_empty_frames_are_rejected(self):
        for header in (struct.pack(">I", 50_000_000), struct.pack(">I", 0)):
            sock = socket.create_connection(("127.0.0.1", self.lab.server.port), timeout=5)
            sock.sendall(header)
            self._expect_disconnect(sock)

    def test_garbage_does_not_crash_the_server(self):
        for payload in (b"GET / HTTP/1.1\r\n\r\n", b"\x00" * 64, b"\xff" * 300,
                        struct.pack(">I", 12) + b"not-json-abc"):
            sock = socket.create_connection(("127.0.0.1", self.lab.server.port), timeout=5)
            sock.sendall(payload)
            try:
                sock.settimeout(2)
                sock.recv(4096)
            except OSError:
                pass
            sock.close()
        # A normal client is still served afterwards.
        self.assertTrue(self.lab.connect().request("ping")["pong"])

    def test_malformed_key_exchange_gets_a_generic_answer(self):
        sock = socket.create_connection(("127.0.0.1", self.lab.server.port), timeout=5)
        hello = {"type": "hello", "version": 1, "mode": "secure",
                 "client_nonce": "AAAAAAAAAAAAAAAAAAAAAA==", "wrapped_key": "AAAA"}
        send_frame(sock, json.dumps(hello).encode(), 8192)
        reply = json.loads(recv_frame(sock, 8192))
        self.assertEqual(reply["code"], "KEY_EXCHANGE_FAILED")
        self.assertNotIn("padding", reply["message"].lower())
        sock.close()

    def test_many_requests_on_one_session(self):
        client = self.lab.login(EMPLOYEE_USER)
        for _ in range(60):
            self.assertEqual(client.request("whoami")["username"], EMPLOYEE_USER)

    def test_concurrent_clients_are_served_independently(self):
        clients = [self.lab.login(name) for name in ("ayesha", "bilal", "sara", "kamran")]
        names = [client.request("my_profile")["username"] for client in clients]
        self.assertEqual(names, ["ayesha", "bilal", "sara", "kamran"])


class HardenedDefaultTests(LabTestCase):
    def test_plaintext_port_is_closed_by_default(self):
        self.assertIsNone(self.lab.server.lab_port)
        self.assertEqual(len(self.lab.server._listeners), 1)

    def test_server_listens_on_loopback_only(self):
        self.assertEqual(self.lab.settings.host, "127.0.0.1")
        address = self.lab.server._listeners[0][0].getsockname()
        self.assertEqual(address[0], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
