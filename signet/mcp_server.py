#!/usr/bin/env python3
"""
Backward-compatible facade for Signet's native MCP Streamable HTTP server.

All implementation modules now live under `signet/mcp/`:
- `signet.mcp.schemas`: tool definitions, optional toolsets, and schema token helpers.
- `signet.mcp.instructions`: Turn-0 `initialize.instructions` builder (`<= 1400` chars).
- `signet.mcp.dispatch`: JSON-RPC 2.0 dispatch, internal handler routing, and metrics.
- `signet.mcp.transport`: `MCPNotificationHub`, `_ManagedSSEResponse`, and Streamable HTTP handlers.
- `signet.mcp`: per-app `MCPServerRuntime` container and `build_mcp_routes(...)`.

Retains `import time` so `mock.patch.object(mcp_server.time, "monotonic", ...)` stays live.
"""

from __future__ import annotations

import time  # noqa: F401 - preserved for monkeypatch compatibility (test_sse_eviction_and_delete.py)

from . import office_ops  # noqa: F401 - preserved for backward compatibility
from .mcp import MCPServerRuntime, build_mcp_routes
from .mcp.dispatch import (
    DEFAULT_MCP_VERSION,
    MAX_NON_STREAM_JOB_WAIT_SEC,
    MCP_SERVER_NAME,
    MCP_SERVER_VERSION,
    SUPPORTED_MCP_VERSIONS,
)
from .mcp.schemas import (
    LITE_DISABLED_TOOLSETS,
    MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
    MCP_OFFICE_READ_TOOL_DEFINITION,
    MCP_OFFICE_WRITE_TOOL_DEFINITION,
    MCP_PROC_TOOL_DEFINITION,
    MCP_SHELL_TOOL_DEFINITION,
    MCP_TOOL_DEFINITIONS,
    OPTIONAL_TOOLSET_TOOLS,
    V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL,
    VALID_OPTIONAL_TOOLSETS,
    _MUTATING_MCP_TOOLS,
    _TOOL_TO_OPTIONAL_TOOLSET,
    _compact_json,
    compute_schema_saved_chars,
    estimate_schema_tokens,
    get_optional_toolset_schema_costs,
    list_effective_native_tool_defs,
    list_effective_tool_names,
    normalize_disabled_toolsets,
)
from .mcp.transport import (
    MAX_ISSUED_SESSIONS,
    MAX_SESSION_CLIENT_NAMES,
    SSE_MAX_GLOBAL_STREAMS,
    SSE_MAX_SESSION_STREAMS,
    SSE_PING_INTERVAL_S,
    UNAUTH_DELETE_MAX_PER_WINDOW,
    UNAUTH_DELETE_RATE_WINDOW_S,
    MCPNotificationHub,
    _ManagedSSEResponse,
    _SAFE_CLIENT_HDR_RE,
    _SAFE_SESSION_ID_RE,
    _SERVER_ISSUED_SESSION_ID_RE,
    log,
)
from .mcp.transport import _cors_headers, _no_store_json, _preflight_handler, _read_bounded_bytes, _resolve_public_base_url, _sha256_hex
from .ts_identity import RESERVED_ALIASES

__all__ = [
    "DEFAULT_MCP_VERSION",
    "LITE_DISABLED_TOOLSETS",
    "MAX_ISSUED_SESSIONS",
    "MAX_NON_STREAM_JOB_WAIT_SEC",
    "MAX_SESSION_CLIENT_NAMES",
    "MCPNotificationHub",
    "MCPServerRuntime",
    "MCP_DESKTOP_HANDOFF_TOOL_DEFINITION",
    "MCP_OFFICE_READ_TOOL_DEFINITION",
    "MCP_OFFICE_WRITE_TOOL_DEFINITION",
    "MCP_PROC_TOOL_DEFINITION",
    "MCP_SERVER_NAME",
    "MCP_SERVER_VERSION",
    "MCP_SHELL_TOOL_DEFINITION",
    "MCP_TOOL_DEFINITIONS",
    "OPTIONAL_TOOLSET_TOOLS",
    "RESERVED_ALIASES",
    "SSE_MAX_GLOBAL_STREAMS",
    "SSE_MAX_SESSION_STREAMS",
    "SSE_PING_INTERVAL_S",
    "SUPPORTED_MCP_VERSIONS",
    "UNAUTH_DELETE_MAX_PER_WINDOW",
    "UNAUTH_DELETE_RATE_WINDOW_S",
    "V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL",
    "VALID_OPTIONAL_TOOLSETS",
    "_MUTATING_MCP_TOOLS",
    "_ManagedSSEResponse",
    "_SAFE_CLIENT_HDR_RE",
    "_SAFE_SESSION_ID_RE",
    "_SERVER_ISSUED_SESSION_ID_RE",
    "_TOOL_TO_OPTIONAL_TOOLSET",
    "_compact_json",
    "_cors_headers",
    "_no_store_json",
    "_preflight_handler",
    "_read_bounded_bytes",
    "_resolve_public_base_url",
    "_sha256_hex",
    "build_mcp_routes",
    "compute_schema_saved_chars",
    "estimate_schema_tokens",
    "get_optional_toolset_schema_costs",
    "list_effective_native_tool_defs",
    "list_effective_tool_names",
    "log",
    "normalize_disabled_toolsets",
    "office_ops",
    "time",
]
