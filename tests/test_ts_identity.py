"""Tailscale-identity auth tests for the fork (stdlib + Starlette + cryptography).

Covers the redesign plan's middleware contract:
- allowlisted node + valid Ed25519 signature + matching whois -> 200, 24 tools
- non-allowlisted node -> 403
- bad signature -> 403
- stale timestamp -> 403; identical signed request replayed -> 403
- query string is covered by the signature; tampering -> 403
- missing identity headers -> 401
- X-Forwarded-For spoof from a non-loopback peer -> denied
- whois failure -> denied
- whois node mismatch (claimed node != whois node) -> 403
- OAuth routes absent entirely; bearer tokens always denied (signing only)
- replay cache fails closed at capacity; bad signatures never reach whois
- malformed timestamps (underscores, signs, spaces) rejected before int()
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import tempfile
import time
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from starlette.applications import Starlette

from signet import mcp_server, server
from signet import ts_identity

_REPO_ROOT = Path(__file__).resolve().parent.parent

NODE_A = "test-muse.example.ts.net"
NODE_A_ID = "nbTESTMUSE0000000001"
IP_A = "100.64.0.1"
NODE_B = "test-other.example.ts.net"
NODE_B_ID = "nbTESTOTHER00000002"
IP_B = "100.64.0.2"
IP_WHOIS_FAIL = "100.64.0.9"

_WHOIS_TEXT = {
    IP_A: (
        "Machine:\n"
        f"  Name:          {NODE_A}\n"
        f"  ID:            {NODE_A_ID}\n"
        f"  Addresses:     [{IP_A}/32]\n"
        "User:\n"
        "  Name:     tester@example.com\n"
        "  ID:       1234\n"
    ),
    IP_B: (
        "Machine:\n"
        f"  Name:          {NODE_B}\n"
        f"  ID:            {NODE_B_ID}\n"
        f"  Addresses:     [{IP_B}/32]\n"
        "User:\n"
        "  Name:     other@example.com\n"
        "  ID:       5678\n"
    ),
}


def _fake_run_whois(ip: str) -> str | None:
    return _WHOIS_TEXT.get(ip)


async def _asgi_request(
    app: Starlette,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    query: str = "",
    client: tuple[str, int] = ("127.0.0.1", 54321),
    port: int = 18787,
) -> tuple[int, dict[str, str], bytes]:
    hdrs: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if body:
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": hdrs,
        "client": client,
        "server": ("127.0.0.1", port),
    }
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
    in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    task = asyncio.create_task(app(scope, in_q.get, out_q.put))
    try:
        await in_q.put({"type": "lifespan.startup"})
        started = await asyncio.wait_for(out_q.get(), timeout=10.0)
        assert started.get("type") == "lifespan.startup.complete", started
        yield
    finally:
        await in_q.put({"type": "lifespan.shutdown"})
        stopped = await asyncio.wait_for(out_q.get(), timeout=10.0)
        await asyncio.wait_for(task, timeout=10.0)
        assert stopped.get("type") == "lifespan.shutdown.complete", stopped


def _pub_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def _signed_headers(
    private_key: Ed25519PrivateKey,
    node: str,
    method: str,
    path: str,
    body: bytes,
    *,
    timestamp: int | None = None,
) -> dict[str, str]:
    ts = timestamp if timestamp is not None else int(time.time())
    sig = ts_identity.sign_request(private_key, method, path, ts, body)
    return {
        "X-Signet-Node": node,
        "X-Signet-Timestamp": str(ts),
        "X-Signet-Signature": sig,
        "Content-Type": "application/json",
    }


class TestTsIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="signet_ts_identity_")
        root = Path(self._td.name)
        self.home = root / "home"
        self.ws = root / "ws"
        self.ws.mkdir()
        self.token = secrets.token_hex(32)
        self.key_a = Ed25519PrivateKey.generate()
        self.key_b = Ed25519PrivateKey.generate()
        self.allowlist_path = root / "allowlist.json"
        self.allowlist_path.write_text(
            json.dumps(
                {
                    "nodes": [
                        {
                            "node": NODE_A,
                            "node_id": NODE_A_ID,
                            "public_key": _pub_b64(self.key_a),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        self._orig_run_whois = ts_identity._run_whois
        ts_identity._run_whois = _fake_run_whois  # type: ignore[assignment]
        ts_identity.clear_whois_cache()
        ts_identity.clear_replay_cache()

    def tearDown(self) -> None:
        ts_identity._run_whois = self._orig_run_whois  # type: ignore[assignment]
        ts_identity.clear_whois_cache()
        ts_identity.clear_replay_cache()
        self._td.cleanup()

    def _make_app(self, **flag_overrides: str) -> Starlette:
        env = {
            "SIGNET_WORKSPACE_ROOT": str(self.ws),
            "SIGNET_SECURITY_PROFILE": "power",
            "SIGNET_PORT": "18787",
            "SIGNET_ALLOW_DESKTOP_HANDOFF": "0",
            "SIGNET_ALLOW_SETUP_UI": "0",
            "SIGNET_TRUSTED_PROXY_HOPS": "1",
            "SIGNET_ALLOWLIST_PATH": str(self.allowlist_path),
        }
        env.update(flag_overrides)
        return server.create_app(home_dir=self.home, env_overrides=env)

    def _mcp_initialize(self, app, headers, *, client=("127.0.0.1", 54321), query=""):
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        return asyncio.run(
            _asgi_request(
                app, "POST", "/mcp", body=body, headers=headers, query=query, client=client
            )
        )

    def _signed_initialize(self, app, *, node=NODE_A, key=None, ip=IP_A,
                           timestamp=None, client=("127.0.0.1", 54321),
                           headers_extra=None):
        key = key if key is not None else self.key_a
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        headers = _signed_headers(key, node, "POST", "/mcp", body, timestamp=timestamp)
        headers["X-Forwarded-For"] = ip
        if headers_extra:
            headers.update(headers_extra)
        return self._mcp_initialize(app, headers, client=client), body

    def test_allowlisted_node_passes_initialize(self) -> None:
        app = self._make_app()
        (status, _hdrs, raw), _body = self._signed_initialize(app)
        self.assertEqual(status, 200, raw[:300])
        obj = json.loads(raw.decode("utf-8"))
        self.assertEqual(obj["result"]["serverInfo"]["name"], "signet")

    def test_allowlisted_node_tools_list(self) -> None:
        app = self._make_app()
        (status, hdrs, raw), _body = self._signed_initialize(app)
        self.assertEqual(status, 200, raw[:300])
        session = hdrs.get("mcp-session-id", "")
        payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        body = json.dumps(payload).encode("utf-8")
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body)
        headers["X-Forwarded-For"] = IP_A
        if session:
            headers["Mcp-Session-Id"] = session
        status, _h2, raw2 = asyncio.run(
            _asgi_request(app, "POST", "/mcp", body=body, headers=headers)
        )
        self.assertEqual(status, 200, raw2[:300])
        obj = json.loads(raw2.decode("utf-8"))
        tools = obj["result"]["tools"]
        # Expected count derives from the registered tool set for this
        # profile (power, no desktop handoff); office extras add tools
        # when installed, so never hardcode the number.
        expected = mcp_server.list_effective_tool_names(
            allow_shell=True, read_only=False, allow_desktop_handoff=False
        )
        self.assertEqual(len(tools), len(expected), [t["name"] for t in tools])
        self.assertEqual({t["name"] for t in tools}, set(expected))

    def test_non_allowlisted_node_403(self) -> None:
        app = self._make_app()
        (status, _h, raw), _b = self._signed_initialize(
            app, node=NODE_B, key=self.key_b, ip=IP_B
        )
        self.assertEqual(status, 403, raw[:300])

    def test_bad_signature_403(self) -> None:
        app = self._make_app()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body)
        # Corrupt the signature (flip the last base64 char to a different valid one).
        bad = headers["X-Signet-Signature"]
        headers["X-Signet-Signature"] = bad[:-1] + ("A" if bad[-1] != "A" else "B")
        headers["X-Forwarded-For"] = IP_A
        status, _h, raw = self._mcp_initialize(app, headers)
        self.assertEqual(status, 403, raw[:300])

    def test_stale_timestamp_rejected(self) -> None:
        app = self._make_app()
        (status, _h, raw), _b = self._signed_initialize(
            app, timestamp=int(time.time()) - 300
        )
        self.assertEqual(status, 403, raw[:300])

    def test_replayed_identical_request_rejected_then_fresh_timestamp_ok(self) -> None:
        app = self._make_app()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        ts = int(time.time())
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts)
        headers["X-Forwarded-For"] = IP_A

        status, _h, raw = self._mcp_initialize(app, headers)
        self.assertEqual(status, 200, raw[:300])
        # Byte-identical replay inside the 60s window is rejected.
        status, _h, raw = self._mcp_initialize(app, headers)
        self.assertEqual(status, 403, raw[:300])
        # The same body re-signed with a fresh timestamp is a new request.
        fresh = _signed_headers(
            self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts + 1
        )
        fresh["X-Forwarded-For"] = IP_A
        status, _h, raw = self._mcp_initialize(app, fresh)
        self.assertEqual(status, 200, raw[:300])

    def test_failed_signature_does_not_poison_replay_cache(self) -> None:
        app = self._make_app()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body)
        headers["X-Forwarded-For"] = IP_A
        tampered = json.dumps({**payload, "id": 2}).encode("utf-8")
        status, _h, raw = asyncio.run(
            _asgi_request(app, "POST", "/mcp", body=tampered, headers=headers)
        )
        self.assertEqual(status, 403, raw[:300])
        # The legitimate request carrying that signature still passes.
        status, _h, raw = self._mcp_initialize(app, headers)
        self.assertEqual(status, 200, raw[:300])

    def test_query_string_covered_by_signature(self) -> None:
        app = self._make_app()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp?a=1", body)
        headers["X-Forwarded-For"] = IP_A
        # Tampered query: signature was made over /mcp?a=1, not /mcp?a=2.
        status, _h, raw = self._mcp_initialize(app, headers, query="a=2")
        self.assertEqual(status, 403, raw[:300])
        # The query as signed passes (and the failed attempt did not
        # consume the signature).
        status, _h, raw = self._mcp_initialize(app, headers, query="a=1")
        self.assertEqual(status, 200, raw[:300])

    def test_replay_reason_and_window_boundary(self) -> None:
        allowlist = ts_identity.Allowlist(self.allowlist_path)
        body = b"{}"
        ts = 1_700_000_000
        headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts)
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers, IP_A, body, now=float(ts)
        )
        self.assertEqual((node, reason), (NODE_A, "ok"))
        # Still inside the inclusive 60s window: replay, not stale.
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers, IP_A, body, now=float(ts + 60)
        )
        self.assertEqual((node, reason), (None, "replay"))
        # Past the window the timestamp itself is stale.
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers, IP_A, body, now=float(ts + 61)
        )
        self.assertEqual((node, reason), (None, "stale_timestamp"))

    def test_replay_cache_expiry_and_cap(self) -> None:
        cache = ts_identity.ReplayCache(max_entries=2, max_per_node=2)
        sig = b"x" * 64
        self.assertEqual(cache.check_and_record(NODE_A, sig, expires_at=100.0, now=50.0), "ok")
        self.assertEqual(cache.check_and_record(NODE_A, sig, expires_at=100.0, now=100.0), "replay")
        # After the validity window the entry expires and can be recorded again.
        self.assertEqual(cache.check_and_record(NODE_A, sig, expires_at=200.0, now=100.001), "ok")
        self.assertEqual(cache.check_and_record(NODE_A, b"y" * 64, expires_at=300.0, now=101.0), "ok")
        # Fail closed at cap: a third unexpired signature is rejected
        # instead of evicting a still-valid entry.
        self.assertEqual(cache.check_and_record(NODE_A, b"z" * 64, expires_at=400.0, now=102.0), "full")
        self.assertEqual(len(cache), 2)
        # Recorded signatures remain replay-protected while full.
        self.assertEqual(cache.check_and_record(NODE_A, sig, expires_at=500.0, now=103.0), "replay")
        # Once entries expire, new signatures are accepted again.
        self.assertEqual(cache.check_and_record(NODE_A, b"z" * 64, expires_at=500.0, now=300.001), "ok")

    def test_replay_cache_per_node_cap(self) -> None:
        cache = ts_identity.ReplayCache(max_entries=10, max_per_node=1)
        self.assertEqual(cache.check_and_record(NODE_A, b"a" * 64, expires_at=100.0, now=50.0), "ok")
        # Node A is at its per-node cap even though the global cap has room.
        self.assertEqual(cache.check_and_record(NODE_A, b"b" * 64, expires_at=100.0, now=50.0), "full")
        # Another node is unaffected.
        self.assertEqual(cache.check_and_record(NODE_B, b"b" * 64, expires_at=100.0, now=50.0), "ok")
        # Node A's recorded signature is still replay-rejected, not evicted.
        self.assertEqual(cache.check_and_record(NODE_A, b"a" * 64, expires_at=100.0, now=50.0), "replay")

    def test_replay_cache_full_rejects_valid_request_503(self) -> None:
        # Fill the process replay cache for NODE_A via a tiny injected
        # cache at the verify layer, then confirm the reason mapping.
        allowlist = ts_identity.Allowlist(self.allowlist_path)
        cache = ts_identity.ReplayCache(max_entries=1, max_per_node=1)
        body = b"{}"
        ts = int(time.time())
        headers1 = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts)
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers1, IP_A, body, replay_cache=cache
        )
        self.assertEqual((node, reason), (NODE_A, "ok"))
        headers2 = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts + 1)
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers2, IP_A, body, replay_cache=cache
        )
        self.assertEqual((node, reason), (None, "replay_cache_full"))
        # The recorded signature still replay-rejects (not evicted).
        node, reason = ts_identity.verify_tailscale_request(
            allowlist, "POST", "/mcp", headers1, IP_A, body, replay_cache=cache
        )
        self.assertEqual((node, reason), (None, "replay"))

    def test_bad_signature_never_calls_whois(self) -> None:
        calls: list[str] = []

        def counting_whois(ip: str) -> str | None:
            calls.append(ip)
            return _fake_run_whois(ip)

        ts_identity._run_whois = counting_whois  # type: ignore[assignment]
        ts_identity.clear_whois_cache()
        try:
            app = self._make_app()
            payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25"},
            }
            body = json.dumps(payload).encode("utf-8")
            headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body)
            bad = headers["X-Signet-Signature"]
            headers["X-Signet-Signature"] = bad[:-1] + ("A" if bad[-1] != "A" else "B")
            headers["X-Forwarded-For"] = IP_A
            status, _h, raw = self._mcp_initialize(app, headers)
            self.assertEqual(status, 403, raw[:300])
            self.assertEqual(calls, [], "junk signature must not spawn whois")
            # A valid signature does reach whois (exactly the last step).
            (status, _h, raw), _b = self._signed_initialize(app)
            self.assertEqual(status, 200, raw[:300])
            self.assertEqual(calls, [IP_A])
        finally:
            ts_identity._run_whois = _fake_run_whois  # type: ignore[assignment]
            ts_identity.clear_whois_cache()

    def test_malformed_timestamps_rejected(self) -> None:
        allowlist = ts_identity.Allowlist(self.allowlist_path)
        body = b"{}"
        ts = int(time.time())
        for bad_ts in (f"{ts:_}", f" {ts}", f"+{ts}", f"-{ts}", f"{ts} ", "1e9", ""):
            headers = _signed_headers(self.key_a, NODE_A, "POST", "/mcp", body, timestamp=ts)
            headers["X-Signet-Timestamp"] = bad_ts
            node, reason = ts_identity.verify_tailscale_request(
                allowlist, "POST", "/mcp", headers, IP_A, body
            )
            self.assertIsNone(node, bad_ts)
            self.assertIn(reason, ("bad_timestamp", "missing_identity_headers"), bad_ts)

    def test_missing_identity_headers_401(self) -> None:
        app = self._make_app()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        body = json.dumps(payload).encode("utf-8")
        status, _h, raw = self._mcp_initialize(
            app, {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 401, raw[:300])

    def test_xff_spoof_from_non_loopback_rejected(self) -> None:
        app = self._make_app()
        # TCP peer is a public IP, so X-Forwarded-For must NOT be trusted;
        # _client_ip returns the peer, whois fails for it, request denied.
        (status, _h, raw), _b = self._signed_initialize(
            app, client=("8.8.8.8", 1234)
        )
        self.assertIn(status, (401, 403), raw[:300])

    def test_whois_failure_denied(self) -> None:
        app = self._make_app()
        (status, _h, raw), _b = self._signed_initialize(app, ip=IP_WHOIS_FAIL)
        self.assertEqual(status, 403, raw[:300])

    def test_whois_node_mismatch_denied(self) -> None:
        app = self._make_app()
        # Valid signature for node A, but the source IP resolves to node B.
        (status, _h, raw), _b = self._signed_initialize(app, ip=IP_B)
        self.assertEqual(status, 403, raw[:300])

    def test_oauth_routes_absent(self) -> None:
        app = self._make_app()

        async def _run() -> None:
            async with _asgi_lifespan(app):
                s1, _h1, _r1 = await _asgi_request(app, "GET", "/.well-known/oauth-protected-resource")
                s2, _h2, _r2 = await _asgi_request(
                    app, "POST", "/oauth/token", body=b"{}", headers={"Content-Type": "application/json"}
                )
                s3, _h3, _r3 = await _asgi_request(app, "GET", "/oauth/authorize")
                return s1, s2, s3

        s1, s2, s3 = asyncio.run(_run())
        self.assertEqual(s1, 404)
        self.assertEqual(s2, 404)
        self.assertEqual(s3, 404)

    def test_local_allowlist_endpoints(self) -> None:
        app = self._make_app()
        csrf = app.state.ctx.local_ui_csrf
        self.assertTrue(csrf)
        ui_headers = {
            "Origin": "http://127.0.0.1:18787",
            "X-Signet-UI-CSRF": csrf,
            "Content-Type": "application/json",
        }

        def local_post(path, payload, headers=None):
            body = json.dumps(payload).encode("utf-8")
            return asyncio.run(
                _asgi_request(app, "POST", path, body=body, headers=headers or ui_headers)
            )

        # Overview carries identity info.
        status, _h, raw = asyncio.run(_asgi_request(app, "GET", "/_local/api/overview"))
        self.assertEqual(status, 200, raw[:300])
        overview = json.loads(raw.decode("utf-8"))
        self.assertEqual(overview["identity"]["auth"], "tailscale-ed25519")
        self.assertNotIn("oauth_enabled", overview)
        self.assertNotIn("master_token_enabled", overview)
        self.assertNotIn("oauth_grants", overview)
        self.assertEqual([n["name"] for n in overview["allowlist_nodes"]], [NODE_A])
        self.assertEqual(overview["identity"]["allowlist_nodes"][0]["node_id"], NODE_A_ID)

        # Mutating without CSRF is rejected.
        status, _h, raw = local_post(
            "/_local/api/allowlist/add",
            {"node": NODE_B, "node_id": NODE_B_ID, "public_key": _pub_b64(self.key_b)},
            headers={"Origin": "http://127.0.0.1:18787", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403, raw[:300])

        # Validation: bad node name and bad public key.
        status, _h, _raw = local_post(
            "/_local/api/allowlist/add",
            {"node": "bad node!", "public_key": _pub_b64(self.key_b)},
        )
        self.assertEqual(status, 400)
        status, _h, _raw = local_post(
            "/_local/api/allowlist/add",
            {"node": NODE_B, "public_key": "not-base64!!"},
        )
        self.assertEqual(status, 400)
        status, _h, _raw = local_post(
            "/_local/api/allowlist/add",
            {"node": NODE_B, "public_key": base64.b64encode(b"short").decode("ascii")},
        )
        self.assertEqual(status, 400)

        # Add node B; file is 0600 and the running app picks it up (mtime reload).
        status, _h, raw = local_post(
            "/_local/api/allowlist/add",
            {"node": NODE_B, "node_id": NODE_B_ID, "public_key": _pub_b64(self.key_b)},
        )
        self.assertEqual(status, 200, raw[:300])
        self.assertFalse(json.loads(raw.decode("utf-8"))["updated"])
        self.assertEqual(self.allowlist_path.stat().st_mode & 0o777, 0o600)
        (status, _h, raw), _b = self._signed_initialize(app, node=NODE_B, key=self.key_b, ip=IP_B)
        self.assertEqual(status, 200, raw[:300])

        # Adding an existing node updates it.
        status, _h, raw = local_post(
            "/_local/api/allowlist/add",
            {"node": NODE_B, "node_id": NODE_B_ID, "public_key": _pub_b64(self.key_b)},
        )
        self.assertEqual(status, 200, raw[:300])
        self.assertTrue(json.loads(raw.decode("utf-8"))["updated"])

        # Removing a missing node is a clean 404.
        status, _h, _raw = local_post(
            "/_local/api/allowlist/remove", {"node": "missing.example.ts.net"}
        )
        self.assertEqual(status, 404)

        # Remove node B; signed requests from it are denied again without restart.
        status, _h, raw = local_post("/_local/api/allowlist/remove", {"node": NODE_B})
        self.assertEqual(status, 200, raw[:300])
        (status, _h, raw), _b = self._signed_initialize(app, node=NODE_B, key=self.key_b, ip=IP_B)
        self.assertEqual(status, 403, raw[:300])

        # Legacy OAuth / master-token UI endpoints no longer exist.
        for path in (
            "/_local/api/oauth/pairing-code",
            "/_local/api/oauth/grants/some-family/alias",
            "/_local/api/oauth/grants/some-family/revoke",
            "/_local/api/oauth/revoke",
            "/_local/api/token",
        ):
            status, _h, raw = local_post(path, {})
            self.assertEqual(status, 404, f"{path}: {raw[:200]}")

    def test_bearer_token_always_denied(self) -> None:
        app = self._make_app()
        status, _h, raw = self._mcp_initialize(
            app, {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        )
        self.assertEqual(status, 401, raw[:300])
        # The 401 hint points at signing, not bearer tokens.
        self.assertIn(b"X-Signet-", raw)

    def test_stale_legacy_env_entries_tolerated_but_inert(self) -> None:
        # Production signet.env may still carry pre-deletion entries;
        # the app must boot, ignore them, and still deny bearer auth.
        app = self._make_app(
            SIGNET_TOKEN=self.token,
            SIGNET_OAUTH_ENABLED="1",
            SIGNET_MASTER_TOKEN_ENABLED="1",
            SIGNET_IDENTITY_AUTH="0",
        )
        status, _h, raw = self._mcp_initialize(
            app, {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"}
        )
        self.assertEqual(status, 401, raw[:300])
        (status, _h, raw), _b = self._signed_initialize(app)
        self.assertEqual(status, 200, raw[:300])


if __name__ == "__main__":
    unittest.main()
