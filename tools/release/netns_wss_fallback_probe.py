#!/usr/bin/env python3
"""Production-daemon WSS fallback probes, inside disposable netns only."""
from __future__ import annotations
import argparse
import gzip
from pathlib import Path
import socket
import ssl
import subprocess
import time


def request(context: ssl.SSLContext, address: tuple[str, int], wire: bytes) -> bytes:
    with socket.create_connection(address, timeout=10) as tcp:
        tcp.settimeout(10)
        with context.wrap_socket(tcp, server_hostname="wss.boreas.test") as tls:
            tls.sendall(wire)
            output = bytearray()
            while True:
                try:
                    block = tls.recv(8192)
                except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
                    break
                if not block:
                    break
                output.extend(block)
                if len(output) > 65536:
                    raise AssertionError("unbounded HTTP response")
            return bytes(output)


def parse(response: bytes) -> tuple[bytes, dict[str, str], bytes]:
    end = response.index(b"\r\n\r\n")
    head = response[:end].decode("ascii")
    lines = head.split("\r\n")
    fields = {}
    for line in lines[1:]:
        name, value = line.split(":", 1)
        fields[name.lower()] = value.strip()
    return lines[0].encode(), fields, response[end + 4:]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--asset", required=True, type=Path)
    parser.add_argument("--address", default="192.0.2.1")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(args.ca)
    address = (args.address, args.port)

    identity = args.asset.read_bytes()
    br = subprocess.run(["brotli", "-q", "11", "-w", "22", "-c", str(args.asset)],
                        check=True, stdout=subprocess.PIPE, timeout=30).stdout
    compressed = subprocess.run(["brotli", "-d", "-c"], input=br, check=True,
                                stdout=subprocess.PIPE, timeout=30).stdout
    assert compressed == identity
    cases = [
        (b"GET / HTTP/1.1\r\nHost: wss.boreas.test\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", b"HTTP/1.1 200 OK", identity),
        (b"GET /some/scanner/path HTTP/1.1\r\nHost: h\r\nAccept-Encoding: br\r\n\r\n", b"HTTP/1.1 200 OK", br),
        (b"HEAD / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: gzip\r\n\r\n", b"HTTP/1.1 200 OK", b""),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999\r\n\r\n", b"HTTP/1.1 400 Bad Request", b""),
        (b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"HTTP/1.1 400 Bad Request", b""),
        (b"GET /tunnel HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\n\r\n", b"HTTP/1.1 400 Bad Request", b""),
        (b"GET / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: identity;q=0, *;q=0\r\n\r\n", b"HTTP/1.1 406 Not Acceptable", b""),
    ]
    for wire, status, expected_body in cases:
        response = request(context, address, wire)
        actual_status, fields, body = parse(response)
        assert actual_status == status, (actual_status, status)
        assert fields["connection"] == "close"
        assert fields["x-content-type-options"] == "nosniff"
        assert fields["x-frame-options"] == "DENY"
        assert "server" not in fields
        assert body == expected_body, (status, len(body), len(expected_body))
        if status == b"HTTP/1.1 200 OK":
            assert fields["content-security-policy"].startswith("default-src 'none'")
            assert "frame-ancestors 'none'" in fields["content-security-policy"]
            assert fields["content-type"] == "text/html; charset=utf-8"
        if body:
            assert int(fields["content-length"]) == len(body)
    for malformed in [
        b"GET / HTTP/1.1\nHost: h\n\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nX: \xff\r\n\r\n",
        b"X" * 9000,
    ]:
        assert not request(context, address, malformed).startswith(b"HTTP/1.1 101")
    print("wss_fallback_daemon=https_certificate_html_head_compression_security_headers_and_scanners_ok")


if __name__ == "__main__":
    main()
