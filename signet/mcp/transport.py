"""MCP Streamable HTTP transport handlers, SSE notification hub, and session/rate-limit helpers."""

from __future__ import annotations

import asyncio
import collections
import hashlib
import json
import logging
import re
import threading
import time
from typing import TYPE_CHECKING, Any, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from ..ts_identity import HEADER_NODE, has_identity_headers
from .dispatch import SUPPORTED_MCP_VERSIONS, handle_jsonrpc_message
from .schemas import _compact_json

if TYPE_CHECKING:
    from . import MCPServerRuntime


log = logging.getLogger("signet.mcp")

SSE_MAX_GLOBAL_STREAMS = 64
SSE_MAX_SESSION_STREAMS = 8
SSE_PING_INTERVAL_S = 15.0
MAX_ISSUED_SESSIONS = 1024
UNAUTH_DELETE_RATE_WINDOW_S = 60.0
UNAUTH_DELETE_MAX_PER_WINDOW = 30

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SERVER_ISSUED_SESSION_ID_RE = re.compile(r"^signet_mcp_[0-9a-f]{24,32}$")
_SAFE_CLIENT_HDR_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
MAX_SESSION_CLIENT_NAMES = 256

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _cors_headers(request: Request, *, allow_methods: str = "GET, POST, DELETE, OPTIONS") -> dict[str, str]:
    origin = (request.headers.get("origin") or "").strip()
    allow_origin = origin if origin and not any(ch in origin for ch in ("\r", "\n")) else "*"
    hdrs = {
        "Access-Control-Allow-Origin": allow_origin,
        "Access-Control-Allow-Methods": allow_methods,
        "Access-Control-Allow-Headers": (
            "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, "
            "Last-Event-ID, X-Signet-Client, X-Signet-Node, "
            "X-Signet-Timestamp, X-Signet-Signature"
        ),
        "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
        "Access-Control-Max-Age": "600",
    }
    if allow_origin != "*":
        hdrs["Vary"] = "Origin"
    return hdrs


def _preflight_handler(allow_methods: str) -> Callable[[Request], Any]:
    async def _handle_options(request: Request) -> Response:
        hdrs = _cors_headers(request, allow_methods=allow_methods)
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=204, headers=hdrs)

    return _handle_options


def _no_store_json(
    payload: dict[str, Any],
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    *,
    request: Request | None = None,
    allow_methods: str = "GET, POST, DELETE, OPTIONS",
) -> JSONResponse:
    h: dict[str, str] = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if request is not None:
        h.update(_cors_headers(request, allow_methods=allow_methods))
    if headers:
        h.update(headers)
    return JSONResponse(payload, status_code=status_code, headers=h)


def _resolve_public_base_url(
    request: Request,
    *,
    public_url: str,
    bind_port: int,
    trusted_proxy_hops: int,
) -> str:
    peer = request.client.host if request.client else ""
    if trusted_proxy_hops > 0 and peer in ("127.0.0.1", "::1"):
        xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
        xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if xf_proto in ("https", "http") and xf_host and _SAFE_HOST_RE.match(xf_host):
            return f"{xf_proto}://{xf_host}"
    cfg_url = str(public_url or "").strip().rstrip("/")
    if cfg_url.startswith(("https://", "http://")) and "YOUR-HOST" not in cfg_url:
        return cfg_url
    host = (request.headers.get("host") or f"127.0.0.1:{bind_port}").strip()
    if not _SAFE_HOST_RE.match(host):
        host = f"127.0.0.1:{bind_port}"
    scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
    return f"{scheme}://{host}"


async def _read_bounded_bytes(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)



class MCPNotificationHub:
    """Thread-safe bounded SSE notification broadcaster for `GET /mcp` clients."""

    def __init__(
        self,
        *,
        max_global: int = SSE_MAX_GLOBAL_STREAMS,
        max_per_session: int = SSE_MAX_SESSION_STREAMS,
    ) -> None:
        self.max_global = max(1, int(max_global))
        self.max_per_session = max(1, int(max_per_session))
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []

    def subscribe(self, session_key: str) -> asyncio.Queue[str | None] | None:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=32)
        evicted: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []
        with self._lock:
            sess_indices = [idx for idx, (_, _, sk) in enumerate(self._subscribers) if sk == session_key]
            excess_sess = len(sess_indices) - self.max_per_session + 1
            if excess_sess > 0:
                to_drop = set(sess_indices[:excess_sess])
                kept: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str]] = []
                for idx, item in enumerate(self._subscribers):
                    if idx in to_drop:
                        evicted.append(item)
                    else:
                        kept.append(item)
                self._subscribers = kept
            while len(self._subscribers) >= self.max_global:
                evicted.append(self._subscribers.pop(0))
            self._subscribers.append((loop, q, session_key))
        for ev_loop, ev_q, _ in evicted:
            if ev_loop.is_closed():
                continue
            try:
                ev_loop.call_soon_threadsafe(self._enqueue, ev_q, None)
            except RuntimeError:
                pass
        return q

    def unsubscribe(self, queue: asyncio.Queue[str | None]) -> None:
        with self._lock:
            self._subscribers = [item for item in self._subscribers if item[1] is not queue]

    def active_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    @staticmethod
    def _enqueue(q: asyncio.Queue[str | None], item: str | None) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass

    def notify_tools_changed(self) -> int:
        payload = json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        with self._lock:
            targets = list(self._subscribers)
        sent = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, payload)
                sent += 1
            except RuntimeError:
                pass
        return sent

    def close_session(self, session_id: str, *, sid_only: bool = False) -> int:
        key = (session_id or "").strip()
        if not key:
            return 0
        if sid_only:
            if key.startswith("ip:"):
                return 0
            sid_key = key if key.startswith("sid:") else f"sid:{key}"
            accepted_keys = {sid_key}
        else:
            accepted_keys = {key}
            if not key.startswith(("sid:", "ip:")):
                accepted_keys.add(f"sid:{key}")
        with self._lock:
            targets = [item for item in self._subscribers if item[2] in accepted_keys]
            if targets:
                target_ids = {id(item[1]) for item in targets}
                self._subscribers = [item for item in self._subscribers if id(item[1]) not in target_ids]
        closed = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed

    def close_all(self) -> int:
        with self._lock:
            targets = list(self._subscribers)
            self._subscribers.clear()
        closed = 0
        for loop, q, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed


class _ManagedSSEResponse(StreamingResponse):
    """StreamingResponse guaranteeing hub unsubscription even if client aborts before first __anext__."""

    def __init__(
        self,
        *args: Any,
        on_cleanup: Callable[[], None],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_cleanup = on_cleanup
        self._cleaned = False

    def _run_cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            try:
                self._on_cleanup()
            except Exception:
                pass

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._run_cleanup()

    def __del__(self) -> None:
        self._run_cleanup()


def extract_caller_fp(request: Request) -> str:
    """Stable per-caller fingerprint for session bookkeeping.

    Keyed on the claimed Tailscale node name; the signature check has
    already bound that name to the node's key before session state is
    attached to an authenticated request.
    """
    node = (request.headers.get(HEADER_NODE) or "").strip()
    if node:
        return _sha256_hex(node)[:16]
    return ""


def public_base_url(rt: MCPServerRuntime, request: Request) -> str:
    return _resolve_public_base_url(
        request,
        public_url=str(rt.capability_state().get("public_url") or ""),
        bind_port=rt.bind_port,
        trusted_proxy_hops=rt.trusted_proxy_hops,
    )


def mcp_auth_challenge(rt: MCPServerRuntime, request: Request, err_resp: JSONResponse) -> JSONResponse:
    for k, v in _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS").items():
        err_resp.headers[k] = v
    if err_resp.status_code == 401:
        err_resp.headers["WWW-Authenticate"] = 'Signet-Tailscale realm="signet"'
    return err_resp


def audit_unauth_discovery(rt: MCPServerRuntime, request: Request) -> None:
    ip = rt.client_ip(request)
    now = time.monotonic()
    with rt._unauth_audit_lock:
        last = rt._unauth_audit_last.get(ip, 0.0)
        if now - last < 60.0:
            return
        if len(rt._unauth_audit_last) >= 256:
            cutoff = now - 60.0
            for k in [k for k, v in rt._unauth_audit_last.items() if v < cutoff]:
                rt._unauth_audit_last.pop(k, None)
            if len(rt._unauth_audit_last) >= 256:
                rt._unauth_audit_last.clear()
        rt._unauth_audit_last[ip] = now
    rt.audit_event(ip, request.method, "/mcp", 401, {"reason": "unauth_discovery"})


def unauth_discovery_401(rt: MCPServerRuntime, request: Request, *, head_only: bool = False) -> Response:
    audit_unauth_discovery(rt, request)
    hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
    hdrs["WWW-Authenticate"] = 'Signet-Tailscale realm="signet"' 
    hdrs["Cache-Control"] = "no-store"
    if head_only:
        return Response(status_code=401, headers=hdrs)
    return JSONResponse(
        {
            "ok": False,
            "error": "Unauthorized",
            "hint": (
                "Sign the request with the node's Ed25519 key and send "
                "X-Signet-Node / X-Signet-Timestamp / X-Signet-Signature "
                "headers; the signature covers "
                "METHOD\\nPATH[?query]\\nTIMESTAMP\\nSHA256_HEX(body)."
            ),
        },
        status_code=401,
        headers=hdrs,
    )


def resolve_protocol_version_header(request: Request, negotiated: str | None = None) -> str:
    if negotiated:
        return negotiated
    req_hdr = (request.headers.get("mcp-protocol-version") or "").strip()
    if req_hdr in SUPPORTED_MCP_VERSIONS:
        return req_hdr
    return SUPPORTED_MCP_VERSIONS[0]


def is_unauth_delete_rate_limited(rt: MCPServerRuntime, ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - UNAUTH_DELETE_RATE_WINDOW_S
    with rt._unauth_delete_rate_lock:
        dq = rt._unauth_delete_hits.get(ip)
        if dq is None:
            if len(rt._unauth_delete_hits) >= 1024:
                stale_ips = [k for k, v in rt._unauth_delete_hits.items() if not v or v[-1] < cutoff]
                for k in stale_ips:
                    rt._unauth_delete_hits.pop(k, None)
                if len(rt._unauth_delete_hits) >= 1024:
                    rt._unauth_delete_hits.clear()
            dq = collections.deque()
            rt._unauth_delete_hits[ip] = dq
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= UNAUTH_DELETE_MAX_PER_WINDOW:
            return True
        dq.append(now)
        return False


def audit_unauth_delete_noop(rt: MCPServerRuntime, ip: str) -> None:
    now = time.monotonic()
    with rt._unauth_delete_audit_lock:
        last = rt._unauth_delete_audit_last.get(ip)
        if last is not None and now - last < 60.0:
            return
        if len(rt._unauth_delete_audit_last) >= 256:
            cutoff = now - 60.0
            for k in [k for k, v in rt._unauth_delete_audit_last.items() if v < cutoff]:
                rt._unauth_delete_audit_last.pop(k, None)
            if len(rt._unauth_delete_audit_last) >= 256:
                rt._unauth_delete_audit_last.clear()
        rt._unauth_delete_audit_last[ip] = now
    rt.audit_event(ip, "DELETE", "/mcp", 204, {"unauth_teardown": True, "closed_streams": 0})


async def handle_mcp_post(rt: MCPServerRuntime, request: Request) -> Response:
    # Unauthenticated discovery probes (missing Signet identity headers)
    # return 401 + WWW-Authenticate WITHOUT calling
    # check_auth/record_auth_failure so clients never self-429.
    if not has_identity_headers(request.headers):
        return unauth_discovery_401(rt, request)
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err)
    if rt.capability_state().get("setup_required"):
        rt.audit_event(rt.client_ip(request), "POST", "/mcp", 503, {"reason": "setup_required"})
        return _no_store_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32000,
                    "message": f"Gateway setup required: open http://127.0.0.1:{rt.bind_port}/ui to choose a workspace first.",
                },
            },
            status_code=503,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )
    ip = rt.client_ip(request)
    t0 = time.monotonic()
    try:
        raw_body = await _read_bounded_bytes(request, rt.max_body_bytes)
        if not raw_body.strip():
            raise ValueError("Empty JSON-RPC body")
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        status = 413 if "exceeds" in str(exc).lower() else 400
        rt.audit_event(ip, "POST", "/mcp", status, {"reason": "invalid_json_body"})
        return _no_store_json(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
            status_code=status,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )

    out_headers: dict[str, str] = {"Cache-Control": "no-store"}
    out_headers.update(_cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS"))
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""

    if isinstance(payload, list):
        if not payload or len(payload) > 20:
            rt.audit_event(ip, "POST", "/mcp", 400, {"reason": "invalid_batch_size"})
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch must contain 1..20 requests"}},
                status_code=400,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        responses: list[dict[str, Any]] = []
        neg_ver_batch: str | None = None
        try:
            for item in payload:
                resp_obj, new_sid, neg_ver = await handle_jsonrpc_message(rt, request, item)
                if new_sid:
                    out_headers["Mcp-Session-Id"] = new_sid
                if neg_ver:
                    neg_ver_batch = neg_ver
                if resp_obj is not None:
                    responses.append(resp_obj)
        except Exception as exc:
            log.exception("Unhandled error in MCP batch request")
            rt.audit_event(ip, "POST", "/mcp", 500, {"batch": len(payload), "error": type(exc).__name__})
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
                status_code=500,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        if existing_sid and "Mcp-Session-Id" not in out_headers:
            out_headers["Mcp-Session-Id"] = existing_sid
        out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, neg_ver_batch)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        rt.audit_event(ip, "POST", "/mcp", 202 if not responses else 200, {"batch": len(payload), "elapsed_ms": elapsed_ms})
        if not responses:
            return Response(status_code=202, headers=out_headers)
        return JSONResponse(responses, status_code=200, headers=out_headers)

    method_name = payload.get("method", "unknown") if isinstance(payload, dict) else "invalid"

    # Streamable HTTP (MCP 2025-11-25) notifications/progress heartbeat streaming:
    # Activated strictly when the client supplies params._meta.progressToken on a single
    # tools/call request AND accepts text/event-stream (zero change for plain JSON callers).
    progress_token: str | int | None = None
    if (
        isinstance(payload, dict)
        and method_name == "tools/call"
        and "id" in payload
        and isinstance(payload.get("params"), dict)
    ):
        meta_obj = payload["params"].get("_meta")
        if isinstance(meta_obj, dict):
            raw_pt = meta_obj.get("progressToken")
            if isinstance(raw_pt, int) and not isinstance(raw_pt, bool):
                progress_token = raw_pt
            elif isinstance(raw_pt, str) and 1 <= len(raw_pt.strip()) <= 128:
                progress_token = raw_pt.strip()

    accept_hdr = (request.headers.get("accept") or "").lower()
    wants_sse = "text/event-stream" in accept_hdr
    is_sse_progress = bool(progress_token is not None and wants_sse)
    if hasattr(request, "state"):
        request.state.mcp_sse_progress = is_sse_progress
    if is_sse_progress:
        tool_label = str((payload.get("params") or {}).get("name") or "tool")[:64]
        if existing_sid:
            out_headers["Mcp-Session-Id"] = existing_sid
        out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, None)
        out_headers["X-Accel-Buffering"] = "no"
        out_headers["Connection"] = "keep-alive"

        raw_interval = (request.headers.get("x-signet-progress-interval") or "").strip()
        try:
            interval_s = max(0.05, min(10.0, float(raw_interval))) if raw_interval else 3.0
        except ValueError:
            interval_s = 3.0

        shutdown_event = rt.shutdown_event

        async def _sse_progress_stream():
            task = asyncio.create_task(handle_jsonrpc_message(rt, request, payload))
            step = 0
            try:
                while not task.done():
                    if shutdown_event is not None and shutdown_event.is_set():
                        task.cancel()
                        break
                    done_set, _ = await asyncio.wait({task}, timeout=interval_s)
                    if done_set:
                        break
                    if await request.is_disconnected():
                        task.cancel()
                        break
                    step += 1
                    elapsed_s = round(time.monotonic() - t0, 1)
                    note = {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": progress_token,
                            "progress": step,
                            "message": f"Running {tool_label} ({elapsed_s}s elapsed)...",
                        },
                    }
                    yield f"event: message\ndata: {_compact_json(note)}\n\n"

                if task.cancelled():
                    return
                try:
                    resp_obj_s, _new_sid_s, _neg_ver_s = await task
                except asyncio.CancelledError:
                    return
                except Exception as exc:
                    log.exception("Unhandled error in streaming MCP request method=%s", method_name)
                    rt.audit_event(ip, "POST", "/mcp", 500, {"method": str(method_name)[:64], "stream": True, "error": type(exc).__name__})
                    err_frame = {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"},
                    }
                    yield f"event: message\ndata: {_compact_json(err_frame)}\n\n"
                    return

                elapsed_ms_s = int((time.monotonic() - t0) * 1000)
                rt.audit_event(
                    ip,
                    "POST",
                    "/mcp",
                    200,
                    {"method": str(method_name)[:64], "tool": tool_label, "stream": True, "progress_ticks": step, "elapsed_ms": elapsed_ms_s},
                )
                if resp_obj_s is not None:
                    yield f"event: message\ndata: {_compact_json(resp_obj_s)}\n\n"
            finally:
                if not task.done():
                    task.cancel()
                    try:
                        await task
                    except BaseException:
                        pass

        return StreamingResponse(
            _sse_progress_stream(),
            status_code=200,
            headers=out_headers,
            media_type="text/event-stream",
        )

    try:
        resp_obj, new_sid, neg_ver = await handle_jsonrpc_message(rt, request, payload)
    except Exception as exc:
        log.exception("Unhandled error in MCP request method=%s", method_name)
        rt.audit_event(ip, "POST", "/mcp", 500, {"method": str(method_name)[:64], "error": type(exc).__name__})
        req_id = payload.get("id") if isinstance(payload, dict) else None
        return _no_store_json(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
            status_code=500,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )
    if new_sid:
        out_headers["Mcp-Session-Id"] = new_sid
    elif existing_sid:
        out_headers["Mcp-Session-Id"] = existing_sid
    out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, neg_ver)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    rt.audit_event(ip, "POST", "/mcp", 202 if resp_obj is None else 200, {"method": str(method_name)[:64], "elapsed_ms": elapsed_ms})
    if resp_obj is None:
        return Response(status_code=202, headers=out_headers)
    return JSONResponse(resp_obj, status_code=200, headers=out_headers)


async def handle_mcp_get(rt: MCPServerRuntime, request: Request) -> Response:
    if not request.headers.get("authorization", "").strip() and not has_identity_headers(request.headers):
        return unauth_discovery_401(rt, request, head_only=(request.method == "HEAD"))
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err)

    cors = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
    if request.method == "HEAD":
        hdrs = dict(cors)
        hdrs["Cache-Control"] = "no-store"
        hdrs["MCP-Protocol-Version"] = resolve_protocol_version_header(request)
        return Response(status_code=200, headers=hdrs)

    accept = (request.headers.get("accept") or "").lower()
    if accept and "text/event-stream" not in accept and "*/*" not in accept:
        rt.audit_event(rt.client_ip(request), "GET", "/mcp", 405, {"reason": "accept_not_sse"})
        hdrs = dict(cors)
        hdrs["Allow"] = "POST, GET, HEAD, DELETE, OPTIONS"
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=405, headers=hdrs)

    ip = rt.client_ip(request)
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
    session_key = f"sid:{existing_sid}" if existing_sid else f"ip:{ip}"

    notify_hub = rt.notify_hub
    queue = notify_hub.subscribe(session_key)
    if queue is None:
        rt.audit_event(ip, "GET", "/mcp", 429, {"reason": "sse_stream_cap_reached"})
        return _no_store_json(
            {"ok": False, "error": "Too many concurrent MCP SSE streams"},
            status_code=429,
            headers={"Retry-After": "5"},
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )

    sse_headers = dict(cors)
    sse_headers.update(
        {
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "MCP-Protocol-Version": resolve_protocol_version_header(request),
        }
    )
    if existing_sid:
        sse_headers["Mcp-Session-Id"] = existing_sid

    shutdown_event = rt.shutdown_event

    async def _sse_stream():
        try:
            yield ": connected\n\n"
            while True:
                if shutdown_event is not None and shutdown_event.is_set():
                    break
                if await request.is_disconnected():
                    break

                get_task = asyncio.create_task(queue.get())
                wait_tasks: list[asyncio.Task[Any]] = [get_task]
                sd_task: asyncio.Task[Any] | None = None
                if shutdown_event is not None:
                    sd_task = asyncio.create_task(shutdown_event.wait())
                    wait_tasks.append(sd_task)

                done: set[asyncio.Task[Any]] = set()
                pending: set[asyncio.Task[Any]] = set(wait_tasks)
                try:
                    done, pending = await asyncio.wait(
                        wait_tasks,
                        timeout=SSE_PING_INTERVAL_S,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    to_cancel = [t for t in pending if not t.done()]
                    for t in to_cancel:
                        t.cancel()
                    if to_cancel:
                        try:
                            await asyncio.gather(*to_cancel, return_exceptions=True)
                        except asyncio.CancelledError:
                            pass

                if not done:
                    if await request.is_disconnected():
                        break
                    yield ": ping\n\n"
                    continue

                if sd_task is not None and sd_task in done:
                    break

                if get_task in done:
                    item = get_task.result()
                    if item is None:
                        break
                    yield f"event: message\ndata: {item}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            notify_hub.unsubscribe(queue)

    rt.audit_event(ip, "GET", "/mcp", 200, {"stream": "sse"})
    return _ManagedSSEResponse(
        _sse_stream(),
        media_type="text/event-stream",
        headers=sse_headers,
        on_cleanup=lambda: notify_hub.unsubscribe(queue),
    )


async def handle_mcp_delete(rt: MCPServerRuntime, request: Request) -> Response:
    if not request.headers.get("authorization", "").strip() and not has_identity_headers(request.headers):
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        if not _SERVER_ISSUED_SESSION_ID_RE.match(raw_sid):
            return unauth_discovery_401(rt, request)
        ip = rt.client_ip(request)
        if rt.is_ip_rate_limited(ip) or is_unauth_delete_rate_limited(rt, ip):
            return _no_store_json(
                {"ok": False, "error": "Too many requests"},
                status_code=429,
                headers={"Retry-After": "60"},
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        closed = 0
        if rt.consume_issued_session(raw_sid):
            rt.forget_session_by_id(raw_sid)
            closed = rt.notify_hub.close_session(f"sid:{raw_sid}", sid_only=True)
        if closed > 0:
            rt.audit_event(ip, "DELETE", "/mcp", 204, {"unauth_teardown": True, "closed_streams": closed})
        else:
            audit_unauth_delete_noop(rt, ip)
        hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=204, headers=hdrs)
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err)
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
    if existing_sid:
        rt.forget_session_by_id(existing_sid)
        rt.consume_issued_session(existing_sid)
    closed = rt.notify_hub.close_session(existing_sid) if existing_sid else 0
    rt.audit_event(rt.client_ip(request), "DELETE", "/mcp", 200, {"session_id": existing_sid, "closed_streams": closed})
    return _no_store_json({"ok": True, "closed_streams": closed}, request=request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
