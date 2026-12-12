#!/usr/bin/env python3
"""
Tailscale-identity authentication for the Signet fork.

Replaces OAuth 2.1 + master-token Bearer auth (see redesign plan
`signet-tailscale-identity-redesign.md`):

- The caller's real tailnet IP comes from the existing `_client_ip` logic
  (X-Forwarded-For is trusted only when the TCP peer is 127.0.0.1/::1).
- The IP is resolved with `tailscale whois` (subprocess, cached) to a
  node name / node ID / user.
- The node must be in the allowlist file.
- The request must also carry an Ed25519 signature over a canonical
  string (method + path + timestamp + body SHA-256), verifiable against
  the public key registered for that node in the allowlist. This closes
  the X-Forwarded-For spoofing hole: any local process that can reach
  127.0.0.1:8787 could otherwise forge an XFF header and impersonate
  any node.
- Fail closed: whois failure/timeout, unknown node, bad signature or
  stale timestamp all deny the request.

Quantum resistance is explicitly NOT a requirement here: the transport
is already encrypted twice (WireGuard + TLS via `tailscale serve`); the
signature only has to prove possession of the node's private key.
Ed25519 via Python's standard `cryptography` library is used.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

HEADER_NODE = "x-signet-node"
HEADER_TIMESTAMP = "x-signet-timestamp"
HEADER_SIGNATURE = "x-signet-signature"

SIGNATURE_MAX_SKEW_S = 60
WHOIS_TIMEOUT_S = 5.0
WHOIS_CACHE_TTL_S = 300.0
WHOIS_NEGATIVE_TTL_S = 60.0

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def canonical_string(method: str, path: str, timestamp: int, body: bytes) -> bytes:
    """Canonical string covered by the Ed25519 signature."""
    body_hash = hashlib.sha256(body or b"").hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{body_hash}".encode("ascii")


def _load_ed25519():
    """Lazily import Ed25519 primitives; returns (priv_cls, pub_cls) or (None, None)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )

        return Ed25519PrivateKey, Ed25519PublicKey
    except Exception:
        return None, None


def sign_request(private_key: Any, method: str, path: str, timestamp: int, body: bytes) -> str:
    """Client-side helper: sign a request, returns base64 signature."""
    return base64.b64encode(
        private_key.sign(canonical_string(method, path, timestamp, body))
    ).decode("ascii")


def verify_signature(public_key_b64: str, canonical: bytes, signature_b64: str) -> bool:
    """Verify a base64 Ed25519 signature over `canonical` against a base64 public key."""
    _, pub_cls = _load_ed25519()
    if pub_cls is None:
        return False
    try:
        raw_key = base64.b64decode(public_key_b64, validate=True)
        raw_sig = base64.b64decode(signature_b64, validate=True)
        if len(raw_key) != 32 or len(raw_sig) != 64:
            return False
        pub_cls.from_public_bytes(raw_key).verify(raw_sig, canonical)
        return True
    except Exception:
        return False


class Allowlist:
    """Node allowlist backed by a JSON file, reloaded when the file changes.

    File format:
        {"nodes": [{"node": "muse.example.ts.net",
                     "node_id": "nbR...",
                     "public_key": "<base64 raw 32-byte Ed25519 public key>"}, ...]}
    A missing or unreadable file means an EMPTY allowlist (deny all).
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._nodes: dict[str, dict[str, Any]] = {}
        self._by_id: dict[str, dict[str, Any]] = {}

    def _load_locked(self) -> None:
        try:
            st = self.path.stat()
        except OSError:
            self._mtime = None
            self._nodes = {}
            self._by_id = {}
            return
        if self._mtime is not None and st.st_mtime == self._mtime:
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            nodes = raw.get("nodes", []) if isinstance(raw, dict) else []
        except Exception:
            nodes = []
        by_name: dict[str, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        for entry in nodes:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("node", "")).strip()
            if name and _NODE_NAME_RE.match(name):
                by_name[name] = entry
            node_id = str(entry.get("node_id", "")).strip()
            if node_id:
                by_id[node_id] = entry
        self._nodes = by_name
        self._by_id = by_id
        self._mtime = st.st_mtime

    def lookup(self, node: str) -> dict[str, Any] | None:
        """Look an allowlist entry up by node name or node ID."""
        with self._lock:
            self._load_locked()
            entry = self._nodes.get(node) or self._by_id.get(node)
            return dict(entry) if entry else None

    def node_names(self) -> list[str]:
        with self._lock:
            self._load_locked()
            return sorted(self._nodes)


_WHOIS_CACHE: dict[str, tuple[float, dict[str, str] | None]] = {}
_WHOIS_LOCK = threading.Lock()


def _run_whois(ip: str) -> str | None:
    """Run `tailscale whois <ip>`; returns stdout or None on failure/timeout."""
    try:
        proc = subprocess.run(
            ["tailscale", "whois", ip],
            capture_output=True,
            text=True,
            timeout=WHOIS_TIMEOUT_S,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _parse_whois(text: str) -> dict[str, str] | None:
    """Parse `tailscale whois` output into {name, id, user}."""
    section = ""
    out: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in ("Machine:", "User:"):
            section = stripped[:-1]
            continue
        m = re.match(r"^(Name|ID):\s+(\S+)\s*$", stripped)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2)
        if section == "Machine":
            out["name" if key == "name" else "id"] = val
        elif section == "User" and key == "name":
            out["user"] = val
    if not out.get("name"):
        return None
    return out


def resolve_node(ip: str) -> dict[str, str] | None:
    """Resolve a tailnet IP to {name, id, user} via `tailscale whois` (cached)."""
    now = time.monotonic()
    with _WHOIS_LOCK:
        hit = _WHOIS_CACHE.get(ip)
        if hit is not None and hit[0] > now:
            return dict(hit[1]) if hit[1] is not None else None
    text = _run_whois(ip)
    info = _parse_whois(text) if text else None
    ttl = WHOIS_CACHE_TTL_S if info is not None else WHOIS_NEGATIVE_TTL_S
    with _WHOIS_LOCK:
        _WHOIS_CACHE[ip] = (now + ttl, info)
    return dict(info) if info is not None else None


def clear_whois_cache() -> None:
    """Test helper: drop all cached whois results."""
    with _WHOIS_LOCK:
        _WHOIS_CACHE.clear()


def _header(headers: Any, name: str) -> str:
    """Case-insensitive header lookup over Starlette Headers or a plain dict."""
    try:
        return (headers.get(name) or "").strip()
    except Exception:
        pass
    lowered = {str(k).lower(): v for k, v in dict(headers).items()}
    return str(lowered.get(name.lower(), "") or "").strip()


def has_identity_headers(headers) -> bool:
    """True when all three Tailscale-identity headers are present and non-empty."""
    return bool(
        _header(headers, HEADER_NODE)
        and _header(headers, HEADER_TIMESTAMP)
        and _header(headers, HEADER_SIGNATURE)
    )


def verify_tailscale_request(
    allowlist: Allowlist,
    method: str,
    path: str,
    headers: Any,
    ip: str,
    body: bytes,
) -> tuple[str | None, str]:
    """Verify a Tailscale-identity signed request.

    Returns (node_name, "ok") on success, else (None, reason) where reason
    is one of: missing_identity_headers, bad_timestamp, stale_timestamp,
    node_not_allowlisted, whois_failed, whois_node_mismatch,
    bad_signature, signing_unavailable.
    """
    node = _header(headers, HEADER_NODE)
    ts_raw = _header(headers, HEADER_TIMESTAMP)
    sig = _header(headers, HEADER_SIGNATURE)
    if not node or not ts_raw or not sig:
        return None, "missing_identity_headers"
    if not _NODE_NAME_RE.match(node):
        return None, "node_not_allowlisted"
    try:
        ts = int(ts_raw)
    except ValueError:
        return None, "bad_timestamp"
    if abs(int(time.time()) - ts) > SIGNATURE_MAX_SKEW_S:
        return None, "stale_timestamp"
    entry = allowlist.lookup(node)
    if entry is None:
        return None, "node_not_allowlisted"
    public_key = str(entry.get("public_key", "")).strip()
    if not public_key:
        return None, "bad_signature"
    info = resolve_node(ip)
    if info is None:
        return None, "whois_failed"
    entry_id = str(entry.get("node_id", "")).strip()
    if info.get("name") != node and not (entry_id and info.get("id") == entry_id):
        return None, "whois_node_mismatch"
    _, pub_cls = _load_ed25519()
    if pub_cls is None:
        return None, "signing_unavailable"
    canonical = canonical_string(method, path, ts, body)
    if not verify_signature(public_key, canonical, sig):
        return None, "bad_signature"
    return node, "ok"
