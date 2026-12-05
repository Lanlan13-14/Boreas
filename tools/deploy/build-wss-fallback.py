#!/usr/bin/env python3
"""Build and verify immutable fallback bodies and complete HTTP/1.1 responses."""
from __future__ import annotations
import argparse
import gzip
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "crates/boreas-tunnel/assets"
SOURCE = ASSETS / "wss-fallback.html"
DIGEST = "05a00fa5b6b7f8602f951f47855c22c2c4539afb4ff8b8bf0432ec3555ee9c84"
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
       "script-src 'sha256-YaXtT1S10rXiSYiHRx+xLx6jaAKtLCTEDO2mosvzJoI='; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
SECURITY = ("Cross-Origin-Resource-Policy: same-origin\r\n"
            "Referrer-Policy: no-referrer\r\n"
            "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
            "Connection: close\r\n")


def command(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"{name} is required for Brotli verification")
    return path


def responses() -> dict[str, bytes]:
    raw = SOURCE.read_bytes()
    brotli = (ASSETS / "wss-fallback.html.br").read_bytes()
    zipped = (ASSETS / "wss-fallback.html.gz").read_bytes()
    etag = f'W/"{DIGEST}-boreas"'
    output: dict[str, bytes] = {}
    for name, coding, body in [("identity", "", raw), ("br", "br", brotli), ("gzip", "gzip", zipped)]:
        head = ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                + (f"Content-Encoding: {coding}\r\n" if coding else "")
                + f"Content-Length: {len(body)}\r\nETag: {etag}\r\n"
                + "Vary: Accept-Encoding\r\nCache-Control: public, max-age=3600\r\n"
                + f"Content-Security-Policy: {CSP}\r\n" + SECURITY + "\r\n").encode("ascii")
        output[f"wss-fallback-{name}.head"] = head
        output[f"wss-fallback-{name}.http"] = head + body
    output["wss-fallback-not-modified.head"] = (
        f"HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nVary: Accept-Encoding\r\n"
        "Cache-Control: public, max-age=3600\r\n"
        f"Content-Security-Policy: {CSP}\r\n" + SECURITY + "Content-Length: 0\r\n\r\n").encode("ascii")
    return output


def build() -> None:
    raw = SOURCE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise RuntimeError("update the immutable ETag when changing reviewed HTML")
    compressed = subprocess.run([command("brotli"), "-q", "11", "-w", "22", "-c", str(SOURCE)],
                                check=True, stdout=subprocess.PIPE, timeout=30).stdout
    (ASSETS / "wss-fallback.html.br").write_bytes(compressed)
    (ASSETS / "wss-fallback.html.gz").write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    for name, content in responses().items():
        (ASSETS / name).write_bytes(content)
    check()


def check() -> None:
    raw = SOURCE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise RuntimeError("HTML digest differs from the reviewed immutable ETag")
    if len(raw) > 64 * 1024 or b"\r" in raw:
        raise RuntimeError("HTML must stay bounded and LF-normalized")
    if re.search(rb"(?:src|href)=[\"'](?:https?:|//)", raw):
        raise RuntimeError("external subresources are forbidden")
    if gzip.decompress((ASSETS / "wss-fallback.html.gz").read_bytes()) != raw:
        raise RuntimeError("gzip representation differs from source")
    br = ASSETS / "wss-fallback.html.br"
    subprocess.run([command("brotli"), "--test", str(br)], check=True, timeout=30)
    if subprocess.run([command("brotli"), "-d", "-c", str(br)], check=True,
                      stdout=subprocess.PIPE, timeout=30).stdout != raw:
        raise RuntimeError("Brotli representation differs from source")
    expected = responses()
    for name, content in expected.items():
        if (ASSETS / name).read_bytes() != content:
            raise RuntimeError(f"stale immutable response: {name}")
        if name.endswith(".http"):
            head, body = content.split(b"\r\n\r\n", 1)
            assert int(re.search(rb"Content-Length: ([0-9]+)", head).group(1)) == len(body)
    print(f"verified one-write fallback: identity={len(raw)} br={br.stat().st_size} "
          f"gzip={(ASSETS / 'wss-fallback.html.gz').stat().st_size} sha256={DIGEST}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    args = parser.parse_args()
    try:
        build() if args.build else check()
    except (OSError, RuntimeError, subprocess.SubprocessError, AssertionError) as error:
        print(f"fallback verification failed: {error}", file=sys.stderr)
        raise SystemExit(1)
