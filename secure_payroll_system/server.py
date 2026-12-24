"""server.py - the Secure Payroll System TCP server.

Usage
-----
    python server.py                  hardened default: 127.0.0.1:5050, encrypted only
    python server.py --lab-insecure   ALSO opens the plaintext laboratory port 5051
                                      (Wireshark / Nmap "before hardening" demo)
    python server.py --host 0.0.0.0   listen on all interfaces (prints a warning)

One thread serves each client connection; a background thread runs the
monthly payroll scheduler. All authentication, authorisation, cryptography
and database access happen in this process - the client only sends requests.
"""
from __future__ import annotations

import argparse
import logging
import socket
import sys
import threading
import time
from logging.handlers import RotatingFileHandler

from app import AppContext, build_context
from audit import RESULT_FAILED
from authentication import Session
from config import APP_NAME, APP_VERSION, Settings, load_settings
from errors import AppError
from handlers import dispatch
from protocol import (MODE_PLAINTEXT, MODE_SECURE, ConnectionClosed, HandshakeError,
                      ProtocolError, server_handshake)
from security import KeyStoreError

log = logging.getLogger("payroll.server")


class PayrollServer:
    def __init__(self, settings: Settings, *, otp_sender=None, clock=time.time,
                 today_provider=None, context: AppContext | None = None):
        self.settings = settings
        self.ctx = context or build_context(settings, otp_sender=otp_sender, clock=clock,
                                            today_provider=today_provider)
        self._stop = threading.Event()
        self._listeners: list[tuple[socket.socket, str]] = []
        self._threads: list[threading.Thread] = []
        self._workers: list[threading.Thread] = []
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(settings.max_connections)
        self.port: int | None = None
        self.lab_port: int | None = None

    # ---- sockets -------------------------------------------------------------
    @staticmethod
    def _listen(host: str, port: int) -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform == "win32":
            # On Windows SO_REUSEADDR would let another process hijack the port.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(16)
        listener.settimeout(0.5)    # lets the accept loop notice shutdown
        return listener

    def start(self) -> None:
        main = self._listen(self.settings.host, self.settings.port)
        self.port = main.getsockname()[1]
        self._listeners.append((main, MODE_SECURE))
        if self.settings.allow_plaintext_lab:
            # The plaintext laboratory port is always bound to loopback only.
            lab = self._listen("127.0.0.1", self.settings.lab_plaintext_port)
            self.lab_port = lab.getsockname()[1]
            self._listeners.append((lab, MODE_PLAINTEXT))
        for listener, mode in self._listeners:
            thread = threading.Thread(target=self._accept_loop, args=(listener, mode),
                                      name=f"accept-{mode}", daemon=True)
            thread.start()
            self._threads.append(thread)
        if self.settings.scheduler_enabled:
            self.ctx.scheduler.start()

    def shutdown(self) -> None:
        self._stop.set()
        self.ctx.scheduler.stop()
        for listener, _mode in self._listeners:
            try:
                listener.close()
            except OSError:
                pass
        with self._clients_lock:
            clients = list(self._clients)
        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        # Wait for accept loops and client threads so that no thread touches
        # the database after shutdown() returns.
        for thread in self._threads + self._workers:
            thread.join(timeout=3)
        self._threads.clear()
        self._workers.clear()
        self._listeners.clear()

    def _accept_loop(self, listener: socket.socket, mode: str) -> None:
        while not self._stop.is_set():
            try:
                client, address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._slots.acquire(blocking=False):
                client.close()          # connection limit reached
                continue
            worker = threading.Thread(target=self._serve, args=(client, address, mode),
                                      name=f"client-{address[0]}:{address[1]}", daemon=True)
            worker.start()
            self._workers = [t for t in self._workers if t.is_alive()] + [worker]

    # ---- one client ----------------------------------------------------------
    def _serve(self, client: socket.socket, address, mode: str) -> None:
        session = Session(client_ip=address[0], transport=mode)
        reason = "connection closed"
        with self._clients_lock:
            self._clients.add(client)
        try:
            client.settimeout(self.settings.handshake_timeout_seconds)
            channel = server_handshake(
                client, transport_private_key=self.ctx.keystore.transport_private_key,
                max_frame=self.settings.max_frame_bytes, accept_mode=mode)
            client.settimeout(self.settings.session_idle_timeout_seconds)
            while not self._stop.is_set() and not session.closed:
                request = channel.recv()
                channel.send(dispatch(self.ctx, session, request))
        except socket.timeout:
            reason = "idle timeout"
        except (ConnectionClosed, ConnectionError, OSError):
            pass
        except HandshakeError as exc:
            self._audit_protocol_failure(session, f"handshake failed: {exc}")
        except ProtocolError as exc:
            reason = "protocol error"
            self._audit_protocol_failure(session, f"protocol violation: {exc}")
        except Exception:   # pragma: no cover - last line of defence
            log.exception("unexpected error in client thread")
        finally:
            try:
                self.ctx.auth.end_session(session, reason)
            except Exception:   # pragma: no cover
                log.exception("could not close session cleanly")
            with self._clients_lock:
                self._clients.discard(client)
            try:
                client.close()
            except OSError:
                pass
            self._slots.release()

    def _audit_protocol_failure(self, session: Session, description: str) -> None:
        try:
            self.ctx.audit.log(actor=session.username, role=None, action="PROTOCOL_ERROR",
                               result=RESULT_FAILED, client_ip=session.client_ip,
                               description=description)
        except Exception:   # pragma: no cover
            log.exception("could not audit a protocol failure")


def configure_logging(settings: Settings) -> None:
    """Operational log file. Audit entries are mirrored here; OTPs, passwords
    and keys are never passed to the logging system."""
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(settings.logs_dir / "server.log", maxBytes=1_000_000,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger("payroll")
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    root.propagate = False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} server")
    parser.add_argument("--host", help="interface to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="encrypted application port (default 5050)")
    parser.add_argument("--lab-insecure", action="store_true",
                        help="also open the PLAINTEXT laboratory port (default 5051)")
    parser.add_argument("--no-scheduler", action="store_true",
                        help="do not start the monthly payroll scheduler thread")
    args = parser.parse_args(argv)

    overrides: dict = {"allow_plaintext_lab": args.lab_insecure}
    if args.host:
        overrides["host"] = args.host
    if args.port:
        overrides["port"] = args.port
    if args.no_scheduler:
        overrides["scheduler_enabled"] = False
    settings = load_settings(**overrides)
    configure_logging(settings)

    try:
        server = PayrollServer(settings)
        server.start()
    except (AppError, KeyStoreError) as exc:
        print(f"Cannot start the server: {exc}")
        return 1
    except OSError as exc:
        print(f"Cannot open the listening port: {exc}")
        print("Is another copy of the server already running?")
        return 1

    print("=" * 66)
    print(f" {APP_NAME} server v{APP_VERSION}")
    print("=" * 66)
    print(f" Encrypted port : {settings.host}:{server.port}   (RSA-OAEP + AES-256-GCM)")
    if server.lab_port:
        print(f" PLAINTEXT port : 127.0.0.1:{server.lab_port}   *** LABORATORY MODE ***")
        print(" WARNING: laboratory mode sends passwords and salaries unencrypted.")
        print("          Use it only for the Wireshark / Nmap demonstration.")
    else:
        print(" Plaintext port : closed (hardened default)")
    if settings.host not in ("127.0.0.1", "localhost"):
        print(f" WARNING: listening on {settings.host}, reachable from other machines.")
    print(f" Scheduler      : {'running' if settings.scheduler_enabled else 'disabled'}"
          f" (payroll day {settings.payroll_day})")
    print(f" Signing key    : {server.ctx.keystore.signing_fingerprint}")
    print(" One-time codes for HR / Finance appear in this window (dev delivery).")
    print(" Press Ctrl+C to stop.")
    print("=" * 66, flush=True)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
