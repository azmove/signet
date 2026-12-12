#!/usr/bin/env python3
"""
Hardened Signet local REST gateway (127.0.0.1:8787) for Tailscale Funnel + Cloud Agents.

Factory entry point & backward-compatible facade:
- Zero import-time side effects: `create_app(home_dir=..., env_overrides=...)` instantiates
  a completely isolated `GatewayContext` + `Starlette` ASGI app (`app.state.ctx = ctx`).
- Module-level `app` and legacy globals are lazily initialized via PEP 562 `__getattr__`
  for `uvicorn signet.server:app` and direct `main()` callers.

Security & UX guarantees:
- Binds strictly to 127.0.0.1:<SIGNET_PORT> (never 0.0.0.0).
- Every /v1/*, /jobs* and /mcp endpoint requires Tailscale-identity
  Ed25519 request signing (allowlisted node + whois source check +
  signature + replay cache), with rightmost-XFF validation and a bounded
  1024-key LRU auth rate limiter with throttled signed-request recovery.
- Workspace guardrails under SIGNET_WORKSPACE_ROOT: rejects NUL bytes, trailing
  dots/spaces, NTFS ADS colons, pre-resolve symlinks/junctions, hardlinks (st_nlink > 1),
  .git internals, sensitive filenames/paths, and root governance files.
- Structured allowlisted tools with subcommand/flag hardening, OS+toolchain env allowlist,
  safe PATH-only binary resolution, split sync/async concurrency pools with process-tree
  termination, streaming body/file limits, state-tracked secret redaction, and actionable hints.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import functools
import importlib
from pathlib import Path
import sys
import threading
from typing import Any

# Support direct script invocation (`python signet/server.py`) as a real `signet`
# package member without bare `sys.path.insert(0, str(SCRIPT_DIR))` module duplication.
if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    importlib.import_module("signet")
    __package__ = "signet"

from starlette.applications import Starlette
from starlette.middleware import Middleware

from . import config as cfg
from . import exec_policy
from . import mcp_server
from . import security
from . import ui_bridge
from .context import (
    GatewayContext,
    init_context,
)
from .rest_routes import build_rest_routes
from .security import (
    _SetupGateMiddleware,
)
from .ui_bridge import build_ui_bridge

_DEFAULT_LOCK = threading.Lock()
_DEFAULT_APP: Starlette | None = None
_DEFAULT_CTX: GatewayContext | None = None
_DEFAULT_HANDLERS: dict[str, Any] = {}


def create_app(
    home_dir: Path | str | None = None,
    *,
    env_overrides: dict[str, str] | None = None,
) -> Starlette:
    """
    Create a self-contained Signet Starlette ASGI application bound to an isolated
    `GatewayContext` (attached at `app.state.ctx`). Safe to call multiple times in-process.
    """
    ctx = init_context(home_dir=home_dir, env_overrides=env_overrides)
    rest_routes_list, mcp_handlers = build_rest_routes(ctx)
    ui_routes_list = build_ui_bridge(ctx)

    mcp_routes = mcp_server.build_mcp_routes(
        workspace_root=ctx.runtime.get_workspace_root(),
        public_url_configured=ctx.runtime.get_public_url(),
        bind_port=ctx.bind_port,
        trusted_proxy_hops=ctx.trusted_proxy_hops,
        check_auth=functools.partial(security._check_auth, ctx),
        check_auth_async=functools.partial(security._check_auth_async, ctx),
        record_auth_failure=functools.partial(security._record_auth_failure, ctx),
        is_ip_rate_limited=functools.partial(security._is_ip_rate_limited, ctx),
        client_ip=functools.partial(security._client_ip, ctx),
        audit_event=functools.partial(security.audit_event, ctx),
        max_body_bytes=ctx.max_request_body_bytes,
        allow_shell=ctx.runtime.is_allow_shell(),
        read_only=ctx.runtime.is_read_only(),
        get_runtime_state=functools.partial(ui_bridge._get_mcp_runtime_state, ctx),
        get_capability_state=functools.partial(ui_bridge._get_mcp_capability_state, ctx),
        mcp_hub=ctx.mcp_hub,
        shutdown_event=ctx.shutdown_event,
        notification_hub=ctx.notify_hub,
        on_tool_result=lambda _name, out_c, out_saved_c, schema_saved_c=0: ctx.record_mcp_tool_call(
            out_c, out_saved_c, schema_saved_c
        ),
        handlers=mcp_handlers,
    )

    @asynccontextmanager
    async def _lifespan(_app: Starlette):
        ctx.shutdown_event.clear()
        bind_loop = getattr(ctx.mcp_hub, "bind_loop", None)
        if callable(bind_loop):
            bind_loop(asyncio.get_running_loop())
        start_prewarm_fn = getattr(ctx.mcp_hub, "start_background_prewarm", None)
        prewarm_task = start_prewarm_fn() if callable(start_prewarm_fn) else None
        try:
            yield
        finally:
            ctx.shutdown_event.set()
            if prewarm_task is not None and not prewarm_task.done():
                prewarm_task.cancel()
                try:
                    await prewarm_task
                except (asyncio.CancelledError, Exception):
                    pass
            ctx.notify_hub.close_all()
            await asyncio.to_thread(ctx.procs.close_all)
            await ctx.mcp_hub.close_all()
            with ctx.jobs_lock:
                running_jobs = list(ctx.running_procs.values())
                ctx.running_procs.clear()
            for p in running_jobs:
                if p.poll() is None:
                    await asyncio.to_thread(exec_policy._kill_proc_tree, p.pid)
            if ctx.memory is not None:
                await asyncio.to_thread(ctx.memory.close)
            if ctx.collab is not None:
                await asyncio.to_thread(ctx.collab.close)
            ctx.flush_and_close_log_handles()

    routes = [*rest_routes_list, *mcp_routes, *ui_routes_list]
    starlette_app = Starlette(
        debug=False,
        routes=routes,
        lifespan=_lifespan,
        middleware=[Middleware(_SetupGateMiddleware, ctx=ctx)],
    )
    starlette_app.state.ctx = ctx
    return starlette_app


def _get_default_app() -> Starlette:
    global _DEFAULT_APP, _DEFAULT_CTX, _DEFAULT_HANDLERS
    with _DEFAULT_LOCK:
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
            _DEFAULT_CTX = _DEFAULT_APP.state.ctx
            _DEFAULT_HANDLERS = {
                r.endpoint.__name__: r.endpoint
                for r in _DEFAULT_APP.routes
                if hasattr(r, "endpoint") and getattr(r.endpoint, "__name__", "").startswith("handle_")
            }
        return _DEFAULT_APP


def _get_default_ctx() -> GatewayContext:
    _get_default_app()
    assert _DEFAULT_CTX is not None
    return _DEFAULT_CTX


def get_workspace_root(ctx: GatewayContext | None = None) -> Path:
    return (ctx or _get_default_ctx()).get_workspace_root()


def redact(text: str, ctx: GatewayContext | None = None) -> str:
    if ctx is not None:
        return ctx.redact(text)
    if _DEFAULT_CTX is not None:
        return _DEFAULT_CTX.redact(text)
    return cfg.redact_secrets(text)


def audit_event(
    client_ip: str,
    method: str,
    path: str,
    status: int,
    detail: dict[str, Any] | None = None,
    *,
    ctx: GatewayContext | None = None,
) -> None:
    security.audit_event(ctx or _get_default_ctx(), client_ip, method, path, status, detail)


def resolve_workspace_path_with_root(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str, Path, str]:
    return security.resolve_workspace_path_with_root(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


def resolve_workspace_path(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str]:
    return security.resolve_workspace_path(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


_LAZY_CTX_ATTRS: dict[str, str] = {
    "HOME_DIR": "home_dir",
    "ENV_FILE": "env_file",
    "STATE_DIR": "state_dir",
    "LOG_DIR": "log_dir",
    "BIN_DIR": "bin_dir",
    "JOBS_DB": "jobs_db",
    "MEMORY_DB": "memory_db",
    "COLLAB_DB": "collab_db",
    "AUDIT_LOG": "audit_log",
    "BIND_PORT": "bind_port",
    "RUNTIME": "runtime",
    "NOTIFY_HUB": "notify_hub",
    "CHECKPOINTS": "checkpoints",
    "PROCS": "procs",
    "MCP_HUB": "mcp_hub",
    "MEMORY": "memory",
    "COLLAB": "collab",
    "SHUTDOWN_EVENT": "shutdown_event",
    "MAX_FILE_WRITE_BYTES": "max_file_write_bytes",
    "TRUSTED_PROXY_HOPS": "trusted_proxy_hops",
    "PROTECT_SUBDIR_GOVERNANCE": "protect_subdir_governance",
    "ALLOW_SETUP_UI": "allow_setup_ui",
    "SEARCH_ENGINE_PREF": "search_engine_pref",
    "ENV_PASSTHROUGH_KEYS": "env_passthrough_keys",
    "log": "log",
}


def __getattr__(name: str) -> Any:
    if name == "app":
        return _get_default_app()
    if name in _LAZY_CTX_ATTRS:
        return getattr(_get_default_ctx(), _LAZY_CTX_ATTRS[name])
    if name == "WORKSPACE_ROOT":
        return _get_default_ctx().runtime.get_workspace_root()
    if name == "EXTRA_ROOTS":
        return _get_default_ctx().runtime.get_extra_roots()
    if name == "PUBLIC_URL_CONFIGURED":
        return _get_default_ctx().runtime.get_public_url()
    if name == "READ_ONLY":
        return _get_default_ctx().runtime.is_read_only()
    if name == "ALLOW_SHELL":
        return _get_default_ctx().runtime.is_allow_shell()
    if name.startswith("handle_"):
        _get_default_app()
        if name in _DEFAULT_HANDLERS:
            return _DEFAULT_HANDLERS[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main() -> None:
    import uvicorn

    default_app = _get_default_app()
    ctx: GatewayContext = default_app.state.ctx
    ctx.log.info(
        "Starting Signet on http://%s:%d (workspace=%s, profile=%s, setup_required=%s)",
        ctx.bind_host,
        ctx.bind_port,
        ctx.runtime.get_workspace_root(),
        ctx.runtime.get_security_profile(),
        ctx.runtime.is_setup_required(),
    )
    config = uvicorn.Config(
        default_app,
        host=ctx.bind_host,
        port=ctx.bind_port,
        log_level="warning",
        access_log=False,
        limit_concurrency=ctx.limit_concurrency,
        timeout_keep_alive=30,
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_S,
    )
    _make_server(config, ctx.shutdown_event).run()


# Kept below ctl's SIGTERM->SIGKILL wait (SIGNET_STOP_TIMEOUT, default 10s)
# so the server always finishes its lifespan teardown before ctl escalates.
GRACEFUL_SHUTDOWN_S = 3


def _make_server(config, shutdown_event: asyncio.Event):
    """uvicorn Server that sets shutdown_event as soon as a stop signal lands.

    uvicorn drains open connections first and runs lifespan shutdown (where
    shutdown_event used to be set) only afterwards.  Long-lived MCP SSE
    streams wait on shutdown_event, so they kept the drain busy until
    timeout_graceful_shutdown and ctl escalated to SIGKILL on every restart.
    Setting the event at signal time lets those streams end immediately.
    """
    import uvicorn

    class _SignetServer(uvicorn.Server):
        _signet_loop: asyncio.AbstractEventLoop | None = None

        async def startup(self, sockets=None) -> None:
            self._signet_loop = asyncio.get_running_loop()
            await super().startup(sockets=sockets)

        def handle_exit(self, sig, frame) -> None:
            loop = self._signet_loop
            if loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(shutdown_event.set)
                except RuntimeError:
                    pass
            super().handle_exit(sig, frame)

    return _SignetServer(config)


if __name__ == "__main__":
    main()
