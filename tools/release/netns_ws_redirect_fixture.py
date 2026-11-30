#!/usr/bin/env python3
"""Test-only real TLS redirect ingress; no fabricated hop/E2E/session bytes.

First TLS socket serves an HTTP redirect only. A fresh socket at /tunnel bridges
TLS bytes to the actual daemon listener; its real PQ/E2E authorization stays
end-to-end. Each socket and backend leg is owned until its pumps have joined.
"""
import argparse
import pathlib
import socket
import ssl
import threading

p = argparse.ArgumentParser()
p.add_argument("--address", required=True)
p.add_argument("--backend-port", type=int, default=9443)
p.add_argument("--material", type=pathlib.Path, required=True)
p.add_argument("--ready", type=pathlib.Path, required=True)
p.add_argument("--log", type=pathlib.Path, required=True)
p.add_argument("--stall-second-tls", action="store_true")
a = p.parse_args()
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.minimum_version = ssl.TLSVersion.TLSv1_3
server.load_cert_chain(a.material / "outer.pem", a.material / "outer.key")
client = ssl.create_default_context(cafile=str(a.material / "outer-ca.pem"))
client.minimum_version = ssl.TLSVersion.TLSv1_3
lock = threading.Lock()


def record(event):
    with lock:
        with a.log.open("a") as log:
            log.write(event + "\n")


def handle(raw):
    try:
        raw.settimeout(15)
        if a.stall_second_tls and "redirect" in a.log.read_text().splitlines():
            # Read an actual ClientHello, then wait for caller-owned shutdown.
            if raw.recv(1):
                record("second-tls-started")
                while raw.recv(65536):
                    pass
                record("second-tls-cancelled")
            raw.close()
            return
        with server.wrap_socket(raw, server_side=True) as front:
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                byte = front.recv(1)
                if not byte:
                    return
                head.extend(byte)
                if len(head) > 8192:
                    raise ValueError("HTTP head exceeds fixture limit")
            if head.startswith(b"GET /redirect HTTP/1.1\r\n"):
                front.sendall(b"HTTP/1.1 307 Redirect\r\nLocation: /tunnel\r\n\r\n")
                record("redirect")
                if front.recv(1):
                    raise ValueError("redirector received inner/business bytes")
                return
            if not head.startswith(b"GET /tunnel HTTP/1.1\r\n"):
                raise ValueError("unexpected request target")
            with socket.create_connection((a.address, a.backend_port), timeout=10) as backend_raw:
                with client.wrap_socket(backend_raw, server_hostname="wss.boreas.test") as backend:
                    backend.sendall(head)
                    front.settimeout(None)
                    backend.settimeout(None)
                    record("forward")

                    def pump(src, dst):
                        try:
                            while data := src.recv(65536):
                                dst.sendall(data)
                        except OSError:
                            pass
                        finally:
                            for stream in (src, dst):
                                try:
                                    stream.shutdown(socket.SHUT_RDWR)
                                except OSError:
                                    pass

                    worker = threading.Thread(target=pump, args=(front, backend))
                    worker.start()
                    pump(backend, front)
                    worker.join()
    except (OSError, ValueError) as error:
        record("error:" + type(error).__name__)
        raw.close()


with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((a.address, 8443))
    listener.listen(16)
    a.log.touch()
    a.ready.touch()
    while True:
        raw, _ = listener.accept()
        threading.Thread(target=handle, args=(raw,), daemon=True).start()
