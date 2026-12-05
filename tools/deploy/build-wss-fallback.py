#!/usr/bin/env python3
"""Build and verify two immutable identity responses; no runtime compression."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import re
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


def responses(raw: bytes) -> dict[str, bytes]:
    head = ("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(raw)}\r\nCache-Control: public, max-age=3600\r\n"
            f"Content-Security-Policy: {CSP}\r\n" + SECURITY + "\r\n").encode("ascii")
    return {"wss-fallback-identity.head": head, "wss-fallback-identity.http": head + raw}


def check(raw: bytes) -> None:
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise RuntimeError("update the reviewed immutable HTML digest")
    if len(raw) > 64 * 1024 or b"\r" in raw:
        raise RuntimeError("HTML must stay bounded and LF-normalized")
    if re.search(rb"(?:src|href)=[\"'](?:https?:|//)", raw):
        raise RuntimeError("external subresources are forbidden")
    for name, content in responses(raw).items():
        if (ASSETS / name).read_bytes() != content:
            raise RuntimeError(f"stale immutable response: {name}")
        head, body = content.split(b"\r\n\r\n", 1)
        assert int(re.search(rb"Content-Length: ([0-9]+)", head).group(1)) == len(raw)
        if name.endswith(".head"):
            assert not body
        else:
            assert body == raw
        if name.endswith(".http"):
            assert len(content) == len(responses(raw)["wss-fallback-identity.head"]) + len(raw)
    print(f"verified immutable identity responses: html={len(raw)} sha256={DIGEST}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    args = parser.parse_args()
    try:
        raw = SOURCE.read_bytes()
        if args.build:
            for name, content in responses(raw).items():
                (ASSETS / name).write_bytes(content)
        check(raw)
    except (OSError, RuntimeError, AssertionError) as error:
        print(f"fallback verification failed: {error}", file=sys.stderr)
        raise SystemExit(1)
