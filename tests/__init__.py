"""Fast Python 3.11+ stdlib unit test suite for Signet.

Authentication is Tailscale identity + Ed25519 request signing only.
This package installs a shared test identity so the many functional
tests can make authenticated requests without each re-implementing
signing:

- a throwaway Ed25519 keypair for node ``test-client.example.ts.net``,
- an allowlist file containing that node, exported via
  ``SIGNET_ALLOWLIST_PATH`` (tests that pass their own allowlist path in
  env_overrides still win),
- a fake ``tailscale whois`` that resolves any IP to the test node
  (``test_ts_identity`` replaces it with its own stricter fake), and
- :func:`translate_auth_headers`, which turns a legacy
  ``Authorization: Bearer ...`` header dict into properly signed
  ``X-Signet-*`` headers.  Each distinct bearer value maps to its own
  throwaway node identity (own keypair, allowlist row, tailnet IP), so
  multi-principal tests keep distinct principals.  A request carrying
  ``X-Test-Raw-Auth: 1`` is sent untouched, for tests that assert a raw
  bearer token is rejected.

Requests without an Authorization header are passed through untouched,
so unauthenticated-path tests still exercise the real 401 handling.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from signet import ts_identity

TEST_NODE = "test-client.example.ts.net"
TEST_NODE_ID = "nbTESTCLIENT00000001"
TEST_IP = "100.64.0.1"

TEST_KEY = Ed25519PrivateKey.generate()
_pub_raw = TEST_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
TEST_PUBLIC_KEY_B64 = base64.b64encode(_pub_raw).decode("ascii")

_allowlist_dir = tempfile.mkdtemp(prefix="signet-test-allowlist-")
_allowlist_path = Path(_allowlist_dir) / "allowlist.json"
_allowlist_path.write_text(
    json.dumps(
        {
            "nodes": [
                {
                    "node": TEST_NODE,
                    "node_id": TEST_NODE_ID,
                    "public_key": TEST_PUBLIC_KEY_B64,
                }
            ]
        }
    ),
    encoding="utf-8",
)
os.environ["SIGNET_ALLOWLIST_PATH"] = str(_allowlist_path)


_identities_by_token: dict[str, dict] = {}
_identities_by_ip: dict[str, dict] = {}
_identity_lock = threading.Lock()
_identity_counter = [1]


def _register_identity(node: str, node_id: str, key: Ed25519PrivateKey, ip: str) -> dict:
    pub = base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    ident = {"node": node, "node_id": node_id, "key": key, "ip": ip, "public_key": pub}
    _identities_by_ip[ip] = ident
    # Append to the shared allowlist file; gateways hot-reload by mtime.
    data = json.loads(_allowlist_path.read_text(encoding="utf-8"))
    if not any(n.get("node") == node for n in data["nodes"]):
        data["nodes"].append(
            {"node": node, "node_id": node_id, "public_key": pub}
        )
        _allowlist_path.write_text(json.dumps(data), encoding="utf-8")
        st = _allowlist_path.stat()
        os.utime(_allowlist_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    return ident


def _identity_for_token(token: str) -> dict:
    with _identity_lock:
        ident = _identities_by_token.get(token)
        if ident is not None:
            return ident
        _identity_counter[0] += 1
        n = _identity_counter[0]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:10]
        # "alias:<name>" tokens (multi-principal tests) get a node named
        # exactly <name>, so server-stamped author == <name>.
        node = token[6:] if token.startswith("alias:") and token[6:] else f"test-{digest}.example.ts.net"
        ident = _register_identity(
            node=node,
            node_id=f"nbTEST{digest.upper()}",
            key=Ed25519PrivateKey.generate(),
            ip=f"100.64.{n // 250}.{n % 250 + 1}",
        )
        _identities_by_token[token] = ident
        return ident


def _fake_run_whois(ip: str) -> str:
    ident = _identities_by_ip.get(ip)
    node = ident["node"] if ident else TEST_NODE
    node_id = ident["node_id"] if ident else TEST_NODE_ID
    return (
        "Machine:\n"
        f"  Name:          {node}\n"
        f"  ID:            {node_id}\n"
        f"  Addresses:     [{ip}/32]\n"
        "User:\n"
        "  Name:     tester@example.com\n"
        "  ID:       1234\n"
    )


ts_identity._run_whois = _fake_run_whois  # type: ignore[assignment]


# Identical signed requests inside the 60s window are replay-rejected,
# and functional tests legitimately repeat identical calls.  Allocate a
# distinct in-window timestamp per (method, path, body) tuple so each
# translated request carries a unique signature.
_used_timestamps: dict[tuple[str, str, str, str], set[int]] = {}
_used_lock = threading.Lock()


def _unique_timestamp(node: str, method: str, path: str, body: bytes) -> int:
    key = (node, method.upper(), path, hashlib.sha256(body).hexdigest())
    now = int(time.time())
    with _used_lock:
        used = _used_timestamps.setdefault(key, set())
        # Prune timestamps that have aged out of the window.
        used.intersection_update(range(now - 55, now + 56))
        for offset in range(0, 56):
            for cand in (now + offset, now - offset):
                if cand not in used:
                    used.add(cand)
                    return cand
        # >111 identical requests inside one window (full-suite runs do
        # this): reset the replay cache so functional tests are not
        # throttled by replay protection.  Replay behaviour itself is
        # covered by test_ts_identity, which signs directly and never
        # goes through this translation layer.
        ts_identity.clear_replay_cache()
        used.clear()
        used.add(now)
        return now


def _sign_with(ident: dict, method: str, path: str, body: bytes, query: str) -> dict[str, str]:
    signed_path = f"{path}?{query}" if query else path
    ts = _unique_timestamp(ident["node"], method, signed_path, body)
    return {
        "X-Signet-Node": ident["node"],
        "X-Signet-Timestamp": str(ts),
        "X-Signet-Signature": ts_identity.sign_request(
            ident["key"], method.upper(), signed_path, ts, body
        ),
        "X-Forwarded-For": ident["ip"],
    }


def sign_headers(method: str, path: str, body: bytes = b"", query: str = "") -> dict[str, str]:
    """Signed X-Signet-* headers for the shared test node."""
    ident = {"node": TEST_NODE, "key": TEST_KEY, "ip": TEST_IP}
    return _sign_with(ident, method, path, body, query)


def translate_auth_headers(
    headers: dict[str, str] | None,
    method: str,
    path: str,
    body: bytes = b"",
    query: str = "",
) -> dict[str, str]:
    """Replace a legacy Bearer header with real Signet signing headers.

    No Authorization header -> returned unchanged (unauthenticated test).
    Already-signed headers -> returned unchanged.
    """
    hdrs = dict(headers or {})
    keys = {k.lower(): k for k in hdrs}
    raw_key = keys.get("x-test-raw-auth")
    if raw_key is not None:
        del hdrs[raw_key]
        return hdrs
    if "x-signet-node" in keys:
        return hdrs
    auth_key = keys.get("authorization")
    if auth_key is None:
        return hdrs
    auth_value = str(hdrs.pop(auth_key)).strip()
    token = auth_value[7:].strip() if auth_value.lower().startswith("bearer ") else auth_value
    signed = _sign_with(_identity_for_token(token), method, path, body, query)
    if "x-forwarded-for" in keys:
        signed.pop("X-Forwarded-For", None)
    hdrs.update(signed)
    return hdrs
