#!/usr/bin/env python3
"""
Tailscale-identity authentication for Signet (the only auth mechanism).

- The caller's real tailnet IP comes from the existing `_client_ip` logic
  (X-Forwarded-For is trusted only when the TCP peer is 127.0.0.1/::1).
- The IP is resolved with `tailscale whois` (subprocess, cached) to a
  node name / node ID / user.
- The node must be in the allowlist file.
- The request must also carry an Ed25519 signature over a canonical
  string (method + path/query + timestamp + body SHA-256), verifiable against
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
import heapq
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

HEADER_NODE = "x-signet-node"
HEADER_TIMESTAMP = "x-signet-timestamp"
HEADER_SIGNATURE = "x-signet-signature"

SIGNATURE_MAX_SKEW_S = 60
REPLAY_CACHE_MAX_ENTRIES = 10_000
REPLAY_CACHE_MAX_PER_NODE = 2_500
WHOIS_TIMEOUT_S = 5.0
WHOIS_CACHE_TTL_S = 300.0
WHOIS_NEGATIVE_TTL_S = 60.0

_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
# Strict timestamp shape: int() alone would accept "1_797_000_000", spaces
# and signs; a signing client only ever sends plain decimal seconds.
_TIMESTAMP_RE = re.compile(r"^[0-9]{1,12}$")

# Author names a remote caller may never claim (reserved for local/human
# identities in audit trails and collaboration state).
RESERVED_ALIASES = frozenset(
    {
        "human",
        "chief",
        "system",
        "admin",
        "local-ui",
        "local_ui",
        "overseer",
        "root",
        "coordinator",
    }
)


def canonical_string(method: str, path: str, timestamp: int, body: bytes) -> bytes:
    """Canonical string covered by the Ed25519 signature.

    ``path`` is the request target path, including ``?query`` when a query
    string is present.  Requests without a query therefore retain the exact
    pre-query-coverage canonical form.
    """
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


class ReplayCache:
    """Thread-safe cache of fully verified signatures.

    A signature is retained through the end of its timestamp validity
    window (``signed_timestamp + SIGNATURE_MAX_SKEW_S``, inclusive), so an
    identical signed request cannot be replayed while it would otherwise
    still pass the timestamp check.  Expired entries are pruned on use.

    Fail closed at capacity: when the global cap or the per-node cap is
    full of unexpired entries, new signatures are REJECTED instead of
    evicting still-valid entries (an evicted signature would become
    replayable).  Normal traffic never approaches these caps; a full
    cache means something is wrong.  The per-node cap also stops one
    node from crowding out every other node's replay records.
    """

    def __init__(
        self,
        max_entries: int = REPLAY_CACHE_MAX_ENTRIES,
        max_per_node: int = REPLAY_CACHE_MAX_PER_NODE,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if max_per_node <= 0:
            raise ValueError("max_per_node must be positive")
        self.max_entries = max_entries
        self.max_per_node = max_per_node
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, bytes], float] = {}
        self._per_node: dict[str, int] = {}
        self._expiry_heap: list[tuple[float, int, tuple[str, bytes]]] = []
        self._seq = 0

    def _drop_locked(self, key: tuple[str, bytes]) -> None:
        if self._entries.pop(key, None) is not None:
            node = key[0]
            remaining = self._per_node.get(node, 1) - 1
            if remaining > 0:
                self._per_node[node] = remaining
            else:
                self._per_node.pop(node, None)

    def _prune_locked(self, now: float) -> None:
        # Expiry is inclusive: at now == expires_at the signed timestamp is
        # still within the accepted skew window, so keep the entry.
        while self._expiry_heap and self._expiry_heap[0][0] < now:
            expires_at, _seq, key = heapq.heappop(self._expiry_heap)
            if self._entries.get(key) == expires_at:
                self._drop_locked(key)

    def prune(self, now: float) -> None:
        """Drop entries whose validity window has ended."""
        with self._lock:
            self._prune_locked(now)

    def check_and_record(
        self, node: str, signature: bytes, expires_at: float, now: float
    ) -> str:
        """Atomically record a verified signature.

        Returns "ok" for a first use, "replay" if this exact
        (node, signature) was already recorded and has not expired, or
        "full" if the cache is at capacity with unexpired entries
        (fail closed; nothing is evicted or recorded).
        """
        key = (node, signature)
        with self._lock:
            self._prune_locked(now)
            if key in self._entries:
                return "replay"
            if (
                len(self._entries) >= self.max_entries
                or self._per_node.get(node, 0) >= self.max_per_node
            ):
                return "full"
            self._entries[key] = expires_at
            self._per_node[node] = self._per_node.get(node, 0) + 1
            self._seq += 1
            heapq.heappush(self._expiry_heap, (expires_at, self._seq, key))
            return "ok"

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._per_node.clear()
            self._expiry_heap.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


_REPLAY_CACHE = ReplayCache()


def clear_replay_cache() -> None:
    """Test helper: drop all recorded verified signatures."""
    _REPLAY_CACHE.clear()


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
        self._stamp: tuple[int, int, int, int] | None = None
        self._nodes: dict[str, dict[str, Any]] = {}
        self._by_id: dict[str, dict[str, Any]] = {}

    def _load_locked(self) -> None:
        try:
            st = self.path.stat()
        except OSError:
            self._stamp = None
            self._nodes = {}
            self._by_id = {}
            return
        # mtime alone misses edits: two writes inside the filesystem's
        # timestamp granularity, or a copy that preserves mtime, would keep
        # a revoked node allowlisted.  Key on (mtime_ns, ctime_ns, size,
        # inode) and, like git's racy-clean check, always re-read a file
        # modified within the last 2s.
        stamp = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if stamp == self._stamp and (time.time_ns() - st.st_mtime_ns) > 2_000_000_000:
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
        self._stamp = stamp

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


_TAILSCALE_BIN: str | None = None
_TAILSCALE_BIN_LOCK = threading.Lock()


def _tailscale_bin() -> str | None:
    """Resolve the tailscale CLI to an absolute path once and lock it in.

    Authentication depends on whois output, so the binary must not be
    picked up from a mutable PATH on every call.  SIGNET_TAILSCALE_BIN
    overrides the lookup (must be an absolute, executable path).
    Returns None when no usable binary is found (fail closed).
    """
    global _TAILSCALE_BIN
    with _TAILSCALE_BIN_LOCK:
        if _TAILSCALE_BIN is not None:
            return _TAILSCALE_BIN or None
        override = os.environ.get("SIGNET_TAILSCALE_BIN", "").strip()
        if override:
            resolved = override if os.path.isabs(override) else ""
        else:
            resolved = shutil.which("tailscale") or ""
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            _TAILSCALE_BIN = resolved
        else:
            # Cache the negative result too: a missing binary is a config
            # error, not something to re-probe on every request.
            _TAILSCALE_BIN = ""
        return _TAILSCALE_BIN or None


def _run_whois(ip: str) -> str | None:
    """Run `tailscale whois <ip>`; returns stdout or None on failure/timeout."""
    binary = _tailscale_bin()
    if binary is None:
        return None
    try:
        proc = subprocess.run(
            [binary, "whois", ip],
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
        value = (headers.get(name) or "").strip()
        if value:
            return value
    except Exception:
        pass
    lowered = {str(k).lower(): v for k, v in dict(headers).items()}
    return str(lowered.get(name.lower(), "") or "").strip()


def _header_raw(headers: Any, name: str) -> str:
    """Header lookup WITHOUT stripping, for strict format validation."""
    try:
        value = headers.get(name)
        if value:
            return str(value)
    except Exception:
        pass
    lowered = {str(k).lower(): v for k, v in dict(headers).items()}
    return str(lowered.get(name.lower(), "") or "")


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
    *,
    now: float | None = None,
    replay_cache: ReplayCache | None = None,
) -> tuple[str | None, str]:
    """Verify a Tailscale-identity signed request.

    ``path`` must include ``?query`` when the request has a query string.
    Returns (node_name, "ok") on success, else (None, reason) where reason
    is one of: missing_identity_headers, bad_timestamp, stale_timestamp,
    node_not_allowlisted, whois_failed, whois_node_mismatch,
    bad_signature, signing_unavailable, replay, replay_cache_full.
    """
    current_time = time.time() if now is None else now
    cache = _REPLAY_CACHE if replay_cache is None else replay_cache
    node = _header(headers, HEADER_NODE)
    ts_raw = _header_raw(headers, HEADER_TIMESTAMP)
    sig = _header(headers, HEADER_SIGNATURE)
    if not node or not ts_raw or not sig:
        return None, "missing_identity_headers"
    if not _NODE_NAME_RE.match(node):
        return None, "node_not_allowlisted"
    if not _TIMESTAMP_RE.match(ts_raw):
        return None, "bad_timestamp"
    ts = int(ts_raw)
    if abs(int(current_time) - ts) > SIGNATURE_MAX_SKEW_S:
        return None, "stale_timestamp"
    cache.prune(current_time)
    entry = allowlist.lookup(node)
    if entry is None:
        return None, "node_not_allowlisted"
    public_key = str(entry.get("public_key", "")).strip()
    if not public_key:
        return None, "bad_signature"
    _, pub_cls = _load_ed25519()
    if pub_cls is None:
        return None, "signing_unavailable"
    # Cheap check first: verify the Ed25519 signature (microseconds)
    # before spawning the `tailscale whois` subprocess, so junk-signed
    # requests from any tailnet node cannot drive subprocess execution.
    canonical = canonical_string(method, path, ts, body)
    if not verify_signature(public_key, canonical, sig):
        return None, "bad_signature"
    try:
        raw_sig = base64.b64decode(sig, validate=True)
    except Exception:
        return None, "bad_signature"
    info = resolve_node(ip)
    if info is None:
        return None, "whois_failed"
    entry_id = str(entry.get("node_id", "")).strip()
    if info.get("name") != node and not (entry_id and info.get("id") == entry_id):
        return None, "whois_node_mismatch"
    # Only fully verified signatures are recorded, so failed attempts cannot
    # poison the cache against the legitimate request.  The atomic
    # check-and-record also closes the concurrent-replay race.
    outcome = cache.check_and_record(
        node, raw_sig, ts + SIGNATURE_MAX_SKEW_S, current_time
    )
    if outcome == "replay":
        return None, "replay"
    if outcome == "full":
        return None, "replay_cache_full"
    return node, "ok"
