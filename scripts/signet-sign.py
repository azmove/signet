#!/usr/bin/env python3
"""Dev/test client for the tailscale-identity fork: Ed25519 request signing.

Usage:
  signet-sign.py keygen <keyfile>
      Generate an Ed25519 keypair, save the private key (0600),
      print the base64 public key (paste it into allowlist.json).
  signet-sign.py pubkey <keyfile>
      Print the base64 public key for an existing private key file.
  signet-sign.py call <keyfile> <node> <url> <json-body-file> [xff-ip] [--header "Name: value" ...]
      Sign the request and POST it with curl, printing the curl command,
      HTTP status and response body. Intended for testing only;
      never use test keys in production.

The signature covers: METHOD + "\\n" + PATH + "\\n" + TIMESTAMP + "\\n" +
SHA-256 hex of the exact request body bytes. PATH includes "?query" when
the URL has a query string.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from signet import ts_identity  # noqa: E402


def _load_private_key(path: Path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def _cmd_keygen(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    fd = os.open(args.keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(
        fd,
        key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        ),
    )
    os.close(fd)
    raw_pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    print(base64.b64encode(raw_pub).decode("ascii"))
    return 0


def _cmd_pubkey(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization

    key = _load_private_key(Path(args.keyfile))
    raw_pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    print(base64.b64encode(raw_pub).decode("ascii"))
    return 0


def _cmd_call(args: argparse.Namespace) -> int:
    from urllib.parse import urlparse

    key = _load_private_key(Path(args.keyfile))
    body = Path(args.body_file).read_bytes()
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    ts = int(time.time())
    sig = ts_identity.sign_request(key, "POST", path, ts, body)
    curl = [
        "curl", "-s", "-i", "-X", "POST", args.url,
        "-H", f"X-Signet-Node: {args.node}",
        "-H", f"X-Signet-Timestamp: {ts}",
        "-H", f"X-Signet-Signature: {sig}",
        "-H", "Content-Type: application/json",
        "--data-binary", f"@{args.body_file}",
    ]
    if args.xff_ip:
        curl += ["-H", f"X-Forwarded-For: {args.xff_ip}"]
    for extra in args.header or []:
        curl += ["-H", extra]
    print(" ".join(curl))
    proc = subprocess.run(curl, capture_output=True, text=True, timeout=60)
    sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_keygen = sub.add_parser("keygen")
    p_keygen.add_argument("keyfile")
    p_pubkey = sub.add_parser("pubkey")
    p_pubkey.add_argument("keyfile")
    p_call = sub.add_parser("call")
    p_call.add_argument("keyfile")
    p_call.add_argument("node")
    p_call.add_argument("url")
    p_call.add_argument("body_file")
    p_call.add_argument("xff_ip", nargs="?")
    p_call.add_argument("--header", action="append", default=[])
    args = parser.parse_args()
    if args.cmd == "keygen":
        return _cmd_keygen(args)
    if args.cmd == "pubkey":
        return _cmd_pubkey(args)
    return _cmd_call(args)


if __name__ == "__main__":
    sys.exit(main())
