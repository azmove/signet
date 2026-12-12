"""Unit tests for MCP tool registry counts/gating and initialize instructions."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest

from starlette.applications import Starlette

import signet
from signet import mcp_server, office_ops

try:
    from tests import translate_auth_headers
except ImportError:  # direct `python tests/test_x.py` runs
    from __init__ import translate_auth_headers  # type: ignore[no-redef]


async def _asgi_post_json(
    app: Starlette,
    path: str,
    payload: dict,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload).encode("utf-8")
    headers = translate_auth_headers(headers, "POST", path, body)
    raw_headers = [
        (b"host", b"127.0.0.1:8787"),
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


class TestMcpTools(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="signet_mcp_tools_")
        self.api_token = "tok_" + secrets.token_hex(24)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_list_effective_tool_names_counts_and_gating(self) -> None:
        ro_off = int(office_ops.has_office_read_support())
        rw_off = ro_off + int(office_ops.has_office_write_support())

        ro = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True, allow_desktop_handoff=False)
        ro_desk = mcp_server.list_effective_tool_names(allow_shell=True, read_only=True, allow_desktop_handoff=True)
        std = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False, allow_desktop_handoff=False)
        std_desk = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False, allow_desktop_handoff=True)
        pwr = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False, allow_desktop_handoff=False)
        pwr_desk = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False, allow_desktop_handoff=True)

        self.assertEqual(len(ro), 15 + ro_off)
        self.assertEqual(len(ro_desk), 15 + ro_off)
        self.assertNotIn("desktop_handoff", ro_desk)
        self.assertNotIn("office_write", ro_desk)
        self.assertNotIn("checkpoints_manage", ro)
        self.assertIn("files_search_batch", ro)
        self.assertIn("memory_manage", ro)
        self.assertIn("collab_board", ro)

        self.assertEqual(len(std), 22 + rw_off)
        self.assertEqual(len(std_desk), 23 + rw_off)
        self.assertIn("files_search_batch", std)
        self.assertIn("checkpoints_manage", std)
        self.assertIn("memory_manage", std)
        self.assertIn("collab_board", std)
        self.assertNotIn("desktop_handoff", std)
        self.assertIn("desktop_handoff", std_desk)

        self.assertEqual(len(pwr), 24 + rw_off)
        self.assertEqual(len(pwr_desk), 25 + rw_off)
        self.assertIn("files_search_batch", pwr)
        self.assertIn("checkpoints_manage", pwr)
        self.assertIn("memory_manage", pwr)
        self.assertIn("collab_board", pwr)
        self.assertNotIn("desktop_handoff", pwr)
        self.assertIn("desktop_handoff", pwr_desk)

        # builtin_memory=False hides memory_manage (-1) while keeping collab_board active
        ro_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=True, allow_desktop_handoff=False, builtin_memory=False
        )
        std_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=False, allow_desktop_handoff=False, builtin_memory=False
        )
        std_desk_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=False, allow_desktop_handoff=True, builtin_memory=False
        )
        pwr_nomem = mcp_server.list_effective_tool_names(
            allow_shell=True, read_only=False, allow_desktop_handoff=False, builtin_memory=False
        )
        pwr_desk_nomem = mcp_server.list_effective_tool_names(
            allow_shell=True, read_only=False, allow_desktop_handoff=True, builtin_memory=False
        )
        self.assertEqual(len(ro_nomem), 14 + ro_off)
        self.assertEqual(len(std_nomem), 21 + rw_off)
        self.assertEqual(len(std_desk_nomem), 22 + rw_off)
        self.assertEqual(len(pwr_nomem), 23 + rw_off)
        self.assertEqual(len(pwr_desk_nomem), 24 + rw_off)
        for group in (ro_nomem, std_nomem, std_desk_nomem, pwr_nomem, pwr_desk_nomem):
            self.assertNotIn("memory_manage", group)
            self.assertIn("collab_board", group)
        self.assertEqual(mcp_server.MCP_SERVER_VERSION, signet.__version__)

    def test_dynamic_turn0_initialize_instructions(self) -> None:
        routes = mcp_server.build_mcp_routes(
            workspace_root=Path("/demo/ws"),
            public_url_configured="https://gw.example",
            bind_port=8787,
            trusted_proxy_hops=1,
            check_auth=lambda _req: (True, None),
            record_auth_failure=lambda _ip: None,
            is_ip_rate_limited=lambda _ip: False,
            client_ip=lambda _req: "127.0.0.1",
            audit_event=lambda *_a, **_kw: None,
            max_body_bytes=1024 * 1024,
            handlers={},
            allow_shell=True,
            read_only=False,
            get_runtime_state=lambda: {
                "workspace_root": Path("/demo/ws"),
                "allow_shell": True,
                "read_only": False,
                "allow_desktop_handoff": True,
                "is_broad_workspace": True,
                "shell_dialect": "PowerShell 7.7.0 (pwsh; supports '&&' and ';' with UTF-8)",
                "mount_aliases": [{"alias": "docs", "mode": "ro"}, {"alias": "app", "mode": "rw"}],
                "hub_summary": "MCP Hub: chrome-devtools (3 tools).",
            },
        )
        app = Starlette(routes=routes)
        st, _hdrs, raw = asyncio.run(
            _asgi_post_json(
                app,
                "/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                headers={"Authorization": f"Bearer {self.api_token}"},
            )
        )
        self.assertEqual(st, 200)
        obj = json.loads(raw.decode("utf-8"))
        res = obj["result"]
        self.assertEqual(res["serverInfo"]["version"], signet.__version__)
        instr = res.get("instructions", "")
        self.assertIn("ws", instr)
        self.assertIn("PowerShell 7.7.0", instr)
        self.assertIn("@docs(ro)", instr)
        self.assertIn("@app(rw)", instr)
        self.assertIn("chrome-devtools", instr)
        self.assertIn("files_search_batch", instr)
        self.assertIn("checkpoints_manage", instr)
        self.assertIn("broad drive root", instr)


if __name__ == "__main__":
    unittest.main()
