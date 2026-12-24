"""protocol.py - the client/server wire protocol.

Framing
-------
Every message is one frame: a 4-byte big-endian length followed by that many
payload bytes. TCP is a byte stream, so without framing two messages could be
merged or split; the length prefix plus a hard maximum size also stops a
client from making the server allocate unbounded memory.

Mode B - secure (default, port 5050)
------------------------------------
  1. client -> server  hello      {client_nonce, wrapped_key = RSA-OAEP(secret)}
  2. server -> client  hello_ack  {server_nonce, session_id}
     both sides derive two AES-256 keys with HKDF-SHA256(secret, nonces)
  3. server -> client  finished   AES-GCM{sha256(hello || hello_ack)}
  4. client -> server  finished   AES-GCM{same transcript hash}
  5. every later frame is AES-256-GCM ciphertext of a JSON request/response

The client encrypts the session secret to a public key it already holds
(key pinning - the key is never accepted from the network). Only the real
server can decrypt it, so a valid ``finished`` message authenticates the
server and confirms both sides hold the same keys.

Mode A - plaintext laboratory mode (port 5051, only with --lab-insecure)
-------------------------------------------------------------------------
The same JSON messages are sent unencrypted so that Wireshark can show why
Mode B is needed. It is disabled unless the server is started explicitly in
laboratory mode.

Application messages
--------------------
  request : {"id": <int>, "action": "<name>", "params": {...}}
  response: {"id": <int>, "ok": true,  "data": {...}}
            {"id": <int>, "ok": false, "error": {"code": "...", "message": "..."}}
"""
from __future__ import annotations

import hmac
import json
import os
import socket
import struct

from security import (DecryptionError, RecordCipher, b64d, b64e, derive_session_keys,
                      rsa_oaep_decrypt, rsa_oaep_encrypt, sha256_hex)

PROTOCOL_VERSION = 1
MODE_SECURE = "secure"
MODE_PLAINTEXT = "plaintext"
HELLO_MAX_BYTES = 8192
_HEADER = struct.Struct(">I")
_C2S = b"C2S\x00"
_S2C = b"S2C\x00"


class ProtocolError(Exception):
    """The peer violated the wire protocol."""


class ConnectionClosed(ProtocolError):
    """The peer closed the connection."""


class HandshakeError(ProtocolError):
    """The secure session could not be established."""


# -------------------------------------------------------------- framing ----
def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            raise ConnectionClosed("connection closed by peer")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, payload: bytes, max_frame: int) -> None:
    if len(payload) > max_frame:
        raise ProtocolError("outgoing frame exceeds the maximum size")
    sock.sendall(_HEADER.pack(len(payload)) + payload)


def recv_frame(sock: socket.socket, max_frame: int) -> bytes:
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    if length == 0 or length > max_frame:
        raise ProtocolError(f"invalid frame length {length}")
    return _recv_exact(sock, length)


def _encode(message: dict) -> bytes:
    return json.dumps(message, separators=(",", ":")).encode("utf-8")


def _decode(raw: bytes) -> dict:
    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("frame is not valid JSON") from exc
    if not isinstance(message, dict):
        raise ProtocolError("frame must contain a JSON object")
    return message


# ------------------------------------------------------------- channels ----
class PlainChannel:
    """Mode A: readable JSON frames (laboratory demonstration only)."""

    mode = MODE_PLAINTEXT

    def __init__(self, sock: socket.socket, max_frame: int):
        self._sock = sock
        self._max_frame = max_frame

    def send(self, message: dict) -> None:
        send_frame(self._sock, _encode(message), self._max_frame)

    def recv(self) -> dict:
        return _decode(recv_frame(self._sock, self._max_frame))


class SecureChannel:
    """Mode B: every frame is AES-256-GCM ciphertext."""

    mode = MODE_SECURE

    def __init__(self, sock: socket.socket, max_frame: int, send_key: bytes,
                 recv_key: bytes, send_direction: bytes, recv_direction: bytes,
                 session_id: bytes):
        self._sock = sock
        self._max_frame = max_frame
        self._send = RecordCipher(send_key, send_direction, session_id)
        self._recv = RecordCipher(recv_key, recv_direction, session_id)

    def send(self, message: dict) -> None:
        send_frame(self._sock, self._send.seal(_encode(message)), self._max_frame + 16)

    def recv(self) -> dict:
        ciphertext = recv_frame(self._sock, self._max_frame + 16)
        try:
            return _decode(self._recv.open(ciphertext))
        except DecryptionError as exc:
            raise ProtocolError("message authentication failed") from exc


# ------------------------------------------------------------ handshake ----
def _reject(sock: socket.socket, code: str, message: str) -> None:
    try:
        send_frame(sock, _encode({"type": "error", "code": code, "message": message}),
                   HELLO_MAX_BYTES)
    except OSError:
        pass


def server_handshake(sock: socket.socket, *, transport_private_key, max_frame: int,
                     accept_mode: str):
    """Run the server side of the handshake and return a channel.

    ``accept_mode`` is fixed per listening port: the main port accepts only
    the secure mode and the laboratory port only the plaintext mode, so a
    client can never downgrade a normal session to plaintext.
    """
    hello_raw = recv_frame(sock, HELLO_MAX_BYTES)
    hello = _decode(hello_raw)
    if hello.get("type") != "hello" or hello.get("version") != PROTOCOL_VERSION:
        _reject(sock, "BAD_HELLO", "Unsupported protocol version or message.")
        raise HandshakeError("malformed hello")
    mode = hello.get("mode")
    if mode != accept_mode:
        _reject(sock, "MODE_NOT_ALLOWED",
                f"This port accepts only '{accept_mode}' sessions.")
        raise HandshakeError(f"client requested mode {mode!r} on a {accept_mode} port")

    if accept_mode == MODE_PLAINTEXT:
        send_frame(sock, _encode({"type": "hello_ack", "version": PROTOCOL_VERSION,
                                  "mode": MODE_PLAINTEXT}), HELLO_MAX_BYTES)
        return PlainChannel(sock, max_frame)

    try:
        client_nonce = b64d(hello.get("client_nonce"))
        wrapped_key = b64d(hello.get("wrapped_key"))
        if len(client_nonce) != 16:
            raise ValueError("bad nonce length")
        secret = rsa_oaep_decrypt(transport_private_key, wrapped_key)
        if len(secret) != 32:
            raise ValueError("bad secret length")
    except (ValueError, DecryptionError) as exc:
        # One generic answer for every failure: no padding-oracle style hints.
        _reject(sock, "KEY_EXCHANGE_FAILED", "Secure session could not be established.")
        raise HandshakeError("key exchange failed") from exc

    server_nonce = os.urandom(16)
    session_id = os.urandom(8)
    ack_raw = _encode({"type": "hello_ack", "version": PROTOCOL_VERSION, "mode": MODE_SECURE,
                       "server_nonce": b64e(server_nonce), "session_id": b64e(session_id)})
    send_frame(sock, ack_raw, HELLO_MAX_BYTES)

    c2s_key, s2c_key = derive_session_keys(secret, client_nonce, server_nonce)
    channel = SecureChannel(sock, max_frame, send_key=s2c_key, recv_key=c2s_key,
                            send_direction=_S2C, recv_direction=_C2S, session_id=session_id)
    transcript = sha256_hex(hello_raw + ack_raw)
    channel.send({"type": "finished", "transcript": transcript})
    confirmation = channel.recv()
    if confirmation.get("type") != "finished" or not hmac.compare_digest(
            str(confirmation.get("transcript")), transcript):
        raise HandshakeError("client did not confirm the session keys")
    return channel


def client_handshake(sock: socket.socket, *, mode: str, transport_public_key,
                     max_frame: int):
    """Run the client side of the handshake and return a channel."""
    if mode == MODE_PLAINTEXT:
        send_frame(sock, _encode({"type": "hello", "version": PROTOCOL_VERSION,
                                  "mode": MODE_PLAINTEXT}), HELLO_MAX_BYTES)
        ack = _decode(recv_frame(sock, HELLO_MAX_BYTES))
        if ack.get("type") != "hello_ack" or ack.get("mode") != MODE_PLAINTEXT:
            raise HandshakeError(ack.get("message") or "plaintext mode refused by server")
        return PlainChannel(sock, max_frame)

    if transport_public_key is None:
        raise HandshakeError("the pinned server public key is required for a secure session")
    secret = os.urandom(32)           # fresh random session secret per connection
    client_nonce = os.urandom(16)
    hello_raw = _encode({
        "type": "hello", "version": PROTOCOL_VERSION, "mode": MODE_SECURE,
        "client_nonce": b64e(client_nonce),
        "wrapped_key": b64e(rsa_oaep_encrypt(transport_public_key, secret)),
    })
    send_frame(sock, hello_raw, HELLO_MAX_BYTES)
    ack_raw = recv_frame(sock, HELLO_MAX_BYTES)
    ack = _decode(ack_raw)
    if ack.get("type") != "hello_ack" or ack.get("mode") != MODE_SECURE:
        raise HandshakeError(ack.get("message") or "secure mode refused by server")
    try:
        server_nonce = b64d(ack.get("server_nonce"))
        session_id = b64d(ack.get("session_id"))
    except ValueError as exc:
        raise HandshakeError("malformed hello_ack") from exc

    c2s_key, s2c_key = derive_session_keys(secret, client_nonce, server_nonce)
    channel = SecureChannel(sock, max_frame, send_key=c2s_key, recv_key=s2c_key,
                            send_direction=_C2S, recv_direction=_S2C, session_id=session_id)
    transcript = sha256_hex(hello_raw + ack_raw)
    try:
        finished = channel.recv()
    except ProtocolError as exc:
        raise HandshakeError(
            "server failed to prove possession of the pinned private key") from exc
    if finished.get("type") != "finished" or not hmac.compare_digest(
            str(finished.get("transcript")), transcript):
        raise HandshakeError("handshake transcript mismatch (possible tampering)")
    channel.send({"type": "finished", "transcript": transcript})
    return channel


# ----------------------------------------------------- message builders ----
def ok_response(request_id, data: dict | None = None) -> dict:
    return {"id": request_id, "ok": True, "data": data or {}}


def error_response(request_id, code: str, message: str) -> dict:
    return {"id": request_id, "ok": False, "error": {"code": code, "message": message}}
