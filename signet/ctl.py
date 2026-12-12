#!/usr/bin/env python3
"""
Cross-Platform Supervisor for Signet (ctl.py)

- Windows: Win32 Named Mutex singleton + Win32 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
  with CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread so stopping a Scheduled
  Task always reaps child server processes cleanly with zero port orphans.
- Linux / macOS: fcntl exclusive lockfile + SIGTERM/SIGINT handler + child process group cleanup.

Usage:
  python signet/ctl.py [run|status|stop|restart] [--home DIR]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import locale
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
if __package__ in (None, ""):
    _repo_root = str(SCRIPT_DIR.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    from signet import config as cfg
else:
    from . import config as cfg

IS_WIN = sys.platform == "win32"
IS_DARWIN = sys.platform == "darwin"
DEFAULT_SERVICE_LABEL = "com.azmove.signet"
_SERVICE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
STDERR_MAX_BYTES = 2 * 1024 * 1024


def _stop_timeout_s() -> float:
    """Seconds ctl waits for server.py after SIGTERM before SIGKILL.

    Must exceed the server's own drain (uvicorn timeout_graceful_shutdown)
    plus lifespan teardown, and stay below launchd's ExitTimeOut so launchd
    never SIGKILLs ctl while it is still reaping the server (orphan risk).
    """
    try:
        return max(1.0, min(25.0, float(os.environ.get("SIGNET_STOP_TIMEOUT", "10"))))
    except ValueError:
        return 10.0
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

if IS_WIN:
    import ctypes
    from ctypes import wintypes

    JOB_OBJECT_EXTENDED_LIMIT_INFO = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    CREATE_NO_WINDOW = 0x08000000
    CREATE_SUSPENDED = 0x00000004
    TH32CS_SNAPTHREAD = 0x00000004
    THREAD_SUSPEND_RESUME = 0x0002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    _KERNEL32.CreateMutexW.restype = wintypes.HANDLE
    _KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _KERNEL32.SetInformationJobObject.restype = wintypes.BOOL
    _KERNEL32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _KERNEL32.AssignProcessToJobObject.restype = wintypes.BOOL
    _KERNEL32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _KERNEL32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _KERNEL32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _KERNEL32.Thread32First.restype = wintypes.BOOL
    _KERNEL32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    _KERNEL32.Thread32Next.restype = wintypes.BOOL
    _KERNEL32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _KERNEL32.OpenThread.restype = wintypes.HANDLE
    _KERNEL32.ResumeThread.argtypes = [wintypes.HANDLE]
    _KERNEL32.ResumeThread.restype = wintypes.DWORD
    _KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _KERNEL32.QueryFullProcessImageNameW.restype = wintypes.BOOL


@dataclass(frozen=True)
class CtlContext:
    home_dir: Path
    env_file: Path
    state_dir: Path
    log_dir: Path
    pid_file: Path
    stderr_log: Path
    bind_port: int
    local_health: str


def _build_context(home_arg: str = "") -> CtlContext:
    if home_arg:
        resolved_home = Path(home_arg).expanduser().resolve()
        os.environ["SIGNET_HOME"] = str(resolved_home)
        os.environ["SIGNET_ENV_FILE"] = str(resolved_home / "signet.env")
    home_dir = cfg.resolve_home()
    env_file = cfg.resolve_env_file(home_dir)
    state_dir = home_dir / "state"
    log_dir = home_dir / "logs"
    bind_port = cfg.get_bind_port(home_dir)
    return CtlContext(
        home_dir=home_dir,
        env_file=env_file,
        state_dir=state_dir,
        log_dir=log_dir,
        pid_file=state_dir / "signet.pid",
        stderr_log=log_dir / "signet_stderr.log",
        bind_port=bind_port,
        local_health=f"http://127.0.0.1:{bind_port}/health",
    )


def _setup_log(ctx: CtlContext) -> logging.Logger:
    ctx.log_dir.mkdir(parents=True, exist_ok=True)
    lg = logging.getLogger(f"signet-ctl:{ctx.home_dir}")
    lg.setLevel(logging.INFO)
    if not lg.handlers:
        h = RotatingFileHandler(
            ctx.log_dir / "signet_ctl.log",
            maxBytes=2 * 1024 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        lg.addHandler(h)
    return lg


def _tighten_permissions(path: Path, *, is_dir: bool = False) -> tuple[bool, str]:
    return cfg.tighten_file_acl(path, is_dir=is_dir)


def _acquire_singleton(ctx: CtlContext):
    if IS_WIN:
        mutex_name = rf"Local\Signet-{ctx.bind_port}-Singleton"
        h = _KERNEL32.CreateMutexW(None, False, mutex_name)
        if not h:
            return None
        if ctypes.get_last_error() == 183:
            _KERNEL32.CloseHandle(h)
            return None
        return h
    import fcntl

    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    lock_f = (ctx.state_dir / "signet.lock").open("a+", encoding="utf-8")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock_f.close()
        return None
    # Pre-1.0.1 ctl locked state/signet_<port>.lock instead.  A still-running
    # old ctl holds that file, not ours, so check it too; once it is free it
    # is obsolete and removed.
    legacy = ctx.state_dir / f"signet_{ctx.bind_port}.lock"
    if legacy.exists():
        try:
            with legacy.open("a+", encoding="utf-8") as legacy_f:
                fcntl.flock(legacy_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                legacy.unlink(missing_ok=True)
        except OSError:
            lock_f.close()
            return None
    return lock_f


def _release_singleton(handle) -> None:
    if not handle:
        return
    if IS_WIN:
        _KERNEL32.CloseHandle(handle)
    else:
        try:
            handle.close()
        except Exception:
            pass


def _is_singleton_held(ctx: CtlContext) -> bool:
    if not IS_WIN and not (ctx.state_dir / "signet.lock").exists():
        return False
    probe = _acquire_singleton(ctx)
    if probe is None:
        return True
    _release_singleton(probe)
    return False


def _create_win_job(lg: logging.Logger):
    if not IS_WIN:
        return None
    h = _KERNEL32.CreateJobObjectW(None, None)
    if not h:
        lg.warning("CreateJobObjectW failed (err=%d); child reaper disabled.", ctypes.get_last_error())
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _KERNEL32.SetInformationJobObject(h, JOB_OBJECT_EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info)):
        err = ctypes.get_last_error()
        lg.warning("SetInformationJobObject failed (err=%d); child reaper disabled.", err)
        _KERNEL32.CloseHandle(h)
        return None
    return h


def _resume_win_process_threads(pid: int) -> int:
    if not IS_WIN:
        return 0
    snap = _KERNEL32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return 0
    resumed = 0
    try:
        te = _THREADENTRY32()
        te.dwSize = ctypes.sizeof(_THREADENTRY32)
        if _KERNEL32.Thread32First(snap, ctypes.byref(te)):
            while True:
                if te.th32OwnerProcessID == pid:
                    ht = _KERNEL32.OpenThread(THREAD_SUSPEND_RESUME, False, te.th32ThreadID)
                    if ht:
                        try:
                            if _KERNEL32.ResumeThread(ht) != 0xFFFFFFFF:
                                resumed += 1
                        finally:
                            _KERNEL32.CloseHandle(ht)
                if not _KERNEL32.Thread32Next(snap, ctypes.byref(te)):
                    break
    finally:
        _KERNEL32.CloseHandle(snap)
    return resumed


def _http_code(url: str, timeout: float = 2.5) -> int:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "signet-ctl/1.0"})
        with _LOOPBACK_OPENER.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def _python_exe() -> str:
    exe = Path(sys.executable)
    if IS_WIN and exe.name.lower() == "pythonw.exe":
        cand = exe.with_name("python.exe")
        if cand.exists():
            return str(cand)
    return str(exe)


def _rotate_stderr_log(stderr_log: Path) -> None:
    try:
        if stderr_log.is_file() and stderr_log.stat().st_size > STDERR_MAX_BYTES:
            backup = stderr_log.with_name(stderr_log.name + ".1")
            os.replace(stderr_log, backup)
    except OSError:
        pass


def _tail_lines(path: Path, max_lines: int = 5, extra_tokens: tuple[str, ...] = ()) -> list[str]:
    if not path.is_file():
        return []
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 16384), os.SEEK_SET)
            raw = fh.read().decode("utf-8", errors="replace")
        lines = [ln.rstrip() for ln in raw.splitlines() if ln.strip()]
        return [cfg.redact_secrets(ln, extra_tokens) for ln in lines[-max_lines:]]
    except OSError:
        return []


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WIN:
        h = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        _KERNEL32.CloseHandle(h)
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _powershell_exe() -> str:
    found = shutil.which("powershell")
    if found:
        return found
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    cand = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return cand if os.path.isfile(cand) else "powershell"


def _get_windows_cmdline(pid: int) -> str | None:
    """Return full command line for a Windows PID via CIM (or wmic fallback), or None on query error."""
    if not IS_WIN or pid <= 0:
        return None
    enc = locale.getpreferredencoding(False)
    try:
        proc = subprocess.run(
            [_powershell_exe(), "-NoProfile", "-Command", f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine"],
            capture_output=True,
            text=True,
            encoding=enc,
            errors="replace",
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return (proc.stdout or "").strip()
    except Exception:
        pass
    wmic = shutil.which("wmic")
    if wmic:
        try:
            proc = subprocess.run(
                [wmic, "process", "where", f"ProcessId={int(pid)}", "get", "CommandLine", "/value"],
                capture_output=True,
                text=True,
                encoding=enc,
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode == 0:
                for ln in (proc.stdout or "").splitlines():
                    if ln.strip().lower().startswith("commandline="):
                        return ln.split("=", 1)[1].strip()
                return ""
        except Exception:
            pass
    return None


def _cmdline_matches_script(cmdline: str, expected_script: str) -> bool:
    low = (cmdline or "").lower()
    exp = expected_script.lower()
    if exp in low:
        return True
    if exp == "server.py" and "signet.server" in low:
        return True
    if exp == "ctl.py" and "signet.ctl" in low:
        return True
    return False


def _pid_image_matches(pid: int, expected_names: tuple[str, ...]) -> bool:
    if pid <= 0 or not IS_WIN:
        return False
    h = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if not _KERNEL32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return False
        name = Path(buf.value).name.lower()
        return name in expected_names
    finally:
        _KERNEL32.CloseHandle(h)


def _pid_is_signet(pid: int, expected_script: str) -> bool:
    if pid <= 0:
        return False
    if IS_WIN:
        h = _KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if not _KERNEL32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return False
            name = Path(buf.value).name.lower()
            is_py = name in ("python.exe", "pythonw.exe", "py.exe") or (
                name.startswith("python") and name.endswith(".exe")
            )
            if not is_py:
                return False
        finally:
            _KERNEL32.CloseHandle(h)
        cmdline = _get_windows_cmdline(pid)
        if cmdline is None:
            # Fail closed on Windows if command-line verification is unavailable to prevent PID-reuse kills.
            return False
        return _cmdline_matches_script(cmdline, expected_script)
    proc_cmdline = Path(f"/proc/{pid}/cmdline")
    if proc_cmdline.is_file():
        try:
            raw = proc_cmdline.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
            return _cmdline_matches_script(raw, expected_script)
        except OSError:
            return False
    try:
        p = subprocess.run(
            [cfg.resolve_system_binary("ps"), "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
        )
        return p.returncode == 0 and _cmdline_matches_script(p.stdout or "", expected_script)
    except Exception:
        return False


def _pid_is_cloudflared(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WIN:
        return _pid_image_matches(pid, ("cloudflared.exe",))
    return _pid_is_signet(pid, "cloudflared")


def _terminate_verified_pid(pid: int, *, wait_s: float = 3.5, use_pgid: bool = False) -> None:
    if pid <= 0 or pid == os.getpid():
        return
    if IS_WIN:
        try:
            subprocess.run(
                [cfg.resolve_system_binary("taskkill"), "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except (subprocess.TimeoutExpired, OSError):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline and _pid_alive(pid):
            time.sleep(0.15)
        return
    try:
        if use_pgid and os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGTERM)
        else:
            os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline and _pid_alive(pid):
        time.sleep(0.15)
    if _pid_alive(pid):
        try:
            if use_pgid and os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _request_child_stop(proc: subprocess.Popen, lg: logging.Logger) -> None:
    """Ask server.py to stop without waiting (safe inside a signal handler)."""
    if IS_WIN:
        try:
            subprocess.run(
                [cfg.resolve_system_binary("taskkill"), "/T", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            os.kill(proc.pid, signal.SIGTERM)
        except OSError:
            pass


def _force_kill_child(proc: subprocess.Popen, lg: logging.Logger) -> None:
    """Escalation timer: SIGKILL server.py if it is still unreaped."""
    if proc.returncode is not None:
        return
    lg.warning("Child PID=%d did not exit %.0fs after SIGTERM; sending SIGKILL.", proc.pid, _stop_timeout_s())
    if IS_WIN:
        try:
            proc.kill()
        except OSError:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _terminate_child(proc: subprocess.Popen, lg: logging.Logger) -> None:
    if proc.poll() is not None:
        return
    if IS_WIN:
        try:
            subprocess.run(
                [cfg.resolve_system_binary("taskkill"), "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    timeout_s = _stop_timeout_s()
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        lg.warning("Child PID=%d did not exit %.0fs after SIGTERM; sending SIGKILL.", proc.pid, timeout_s)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass


def _spawn_gateway(ctx: CtlContext, child_env: dict[str, str], h_job, lg: logging.Logger) -> subprocess.Popen:
    _rotate_stderr_log(ctx.stderr_log)
    stderr_fh = ctx.stderr_log.open("ab")
    try:
        kwargs: dict = {
            "cwd": str(ctx.home_dir),
            "env": child_env,
            "stdout": stderr_fh,
            "stderr": stderr_fh,
        }
        use_suspended = bool(IS_WIN and h_job)
        if IS_WIN:
            kwargs["creationflags"] = CREATE_NO_WINDOW | (CREATE_SUSPENDED if use_suspended else 0)
        else:
            kwargs["start_new_session"] = True

        proc = subprocess.Popen([_python_exe(), str(SCRIPT_DIR / "server.py")], **kwargs)
        if IS_WIN and h_job:
            ok = _KERNEL32.AssignProcessToJobObject(h_job, int(proc._handle))
            if not ok:
                lg.warning("AssignProcessToJobObject failed for PID=%d (err=%d).", proc.pid, ctypes.get_last_error())
            if use_suspended:
                resumed = _resume_win_process_threads(proc.pid)
                if resumed == 0:
                    lg.warning("ResumeThread found 0 threads for suspended PID=%d; respawning without CREATE_SUSPENDED.", proc.pid)
                    proc.kill()
                    proc.wait(timeout=5)
                    kwargs["creationflags"] = CREATE_NO_WINDOW
                    proc = subprocess.Popen([_python_exe(), str(SCRIPT_DIR / "server.py")], **kwargs)
                    if not _KERNEL32.AssignProcessToJobObject(h_job, int(proc._handle)):
                        lg.warning("AssignProcessToJobObject failed on fallback PID=%d (err=%d).", proc.pid, ctypes.get_last_error())
        return proc
    finally:
        stderr_fh.close()


def run_forever(ctx: CtlContext) -> None:
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    ctx.log_dir.mkdir(parents=True, exist_ok=True)
    lg = _setup_log(ctx)
    if not ctx.env_file.exists():
        raise FileNotFoundError(f"Missing {ctx.env_file}. Run `signet up` first.")
    lock = _acquire_singleton(ctx)
    if not lock:
        msg = f"Another Signet ctl already holds {ctx.state_dir / 'signet.lock'} (port {ctx.bind_port}); exiting."
        lg.warning(msg)
        print(f"[ERROR] {msg}", file=sys.stderr)
        sys.exit(0)
    _ensure_tailscale_serve(ctx, lg)
    _reclaim_orphan_server(ctx, lg)

    h_job = _create_win_job(lg)
    failures = 0
    backoff = 2.0
    child_env = os.environ.copy()
    child_env["SIGNET_HOME"] = str(ctx.home_dir)
    child_env["SIGNET_ENV_FILE"] = str(ctx.env_file)

    extra_tokens = ()

    current_proc: subprocess.Popen | None = None
    stopping = False

    stop_timer: threading.Timer | None = None

    def _on_signal(signum: int, _frame) -> None:
        # Never wait on the child in here: the handler runs on the main
        # thread while it sits in current_proc.wait(), which holds Popen's
        # waitpid lock.  A nested proc.wait(timeout) can never take that lock,
        # so it never reaps the (already exited) server and always "times
        # out" into SIGKILL.  Signal the child and return; the interrupted
        # wait() resumes, reaps it, and the loop exits on `stopping`.
        nonlocal stopping, stop_timer
        if stopping:
            return
        stopping = True
        lg.info("Received signal %d; shutting down Signet cleanly.", signum)
        proc = current_proc
        if proc is None or proc.returncode is not None:
            raise SystemExit(0)
        _request_child_stop(proc, lg)
        stop_timer = threading.Timer(_stop_timeout_s(), _force_kill_child, args=(proc, lg))
        stop_timer.daemon = True
        stop_timer.start()

    signal.signal(signal.SIGTERM, _on_signal)

    try:
        while not stopping:
            t_start = time.monotonic()
            current_proc = _spawn_gateway(ctx, child_env, h_job, lg)
            _pid_tmp = ctx.pid_file.with_suffix(".pid.tmp")
            _pid_tmp.write_text(
                json.dumps({"supervisor_pid": os.getpid(), "server_pid": current_proc.pid, "port": ctx.bind_port}),
                encoding="utf-8",
            )
            os.replace(_pid_tmp, ctx.pid_file)
            lg.info("Started server.py PID=%d (port=%d)", current_proc.pid, ctx.bind_port)
            rc = current_proc.wait()
            if stopping:
                break
            alive_for = time.monotonic() - t_start
            if alive_for >= 120.0:
                failures = 0
                backoff = 2.0
            else:
                failures += 1
            lg.warning("server.py exited rc=%s after %.1fs (failures=%d)", rc, alive_for, failures)
            if alive_for < 10.0 or rc != 0:
                tail = _tail_lines(ctx.stderr_log, max_lines=5, extra_tokens=extra_tokens)
                if tail:
                    lg.error("Last stderr lines from %s:\n  %s", ctx.stderr_log, "\n  ".join(tail))
            if failures >= 5:
                lg.error("Too many rapid crashes; exiting non-zero for service restart.")
                sys.exit(1)
            time.sleep(backoff)
            backoff = min(60.0, backoff * 2)
    except KeyboardInterrupt:
        stopping = True
        lg.info("Interrupted by user (SIGINT); shutting down Signet.")
    finally:
        if current_proc is not None and current_proc.poll() is None:
            if IS_WIN and h_job:
                _KERNEL32.CloseHandle(h_job)
                h_job = None
                try:
                    current_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _terminate_child(current_proc, lg)
            else:
                _terminate_child(current_proc, lg)
        if stop_timer is not None:
            stop_timer.cancel()
        ctx.pid_file.unlink(missing_ok=True)
        if h_job:
            _KERNEL32.CloseHandle(h_job)
        _release_singleton(lock)


def _reclaim_orphan_server(ctx: CtlContext, lg: logging.Logger) -> None:
    """Stop a server.py left behind by a supervisor that died without reaping it.

    server.py runs in its own session, so when a ctl is SIGKILLed (e.g. by
    launchd's ExitTimeOut) the server survives, keeps the port, and every
    new spawn fails to bind.  Called only after the singleton lock is held,
    so no live ctl owns the recorded server: if it is still a verified
    server.py, it is an orphan.
    """
    data = _read_pid_info(ctx)
    srv_pid = int(data.get("server_pid") or 0)
    sup_pid = int(data.get("supervisor_pid") or 0)
    if srv_pid <= 0 or srv_pid == os.getpid():
        return
    if sup_pid > 0 and sup_pid != os.getpid() and _pid_alive(sup_pid) and _pid_is_signet(sup_pid, "ctl.py"):
        return
    if _pid_alive(srv_pid) and _pid_is_signet(srv_pid, "server.py"):
        lg.warning("Reclaiming orphaned server.py PID=%d from a dead supervisor (PID=%d).", srv_pid, sup_pid)
        _terminate_verified_pid(srv_pid, wait_s=_stop_timeout_s(), use_pgid=True)


def _service_label(ctx: CtlContext) -> str:
    """LaunchAgent label: SIGNET_SERVICE_LABEL (env, then signet.env) or default."""
    raw = os.environ.get("SIGNET_SERVICE_LABEL", "").strip()
    if not raw:
        raw = cfg.parse_env_file(ctx.env_file).get("SIGNET_SERVICE_LABEL", "").strip()
    if raw and _SERVICE_LABEL_RE.fullmatch(raw):
        return raw
    return DEFAULT_SERVICE_LABEL


def _launchctl_bin() -> str | None:
    found = shutil.which("launchctl")
    if found:
        return found
    return "/bin/launchctl" if os.path.isfile("/bin/launchctl") else None


def _launchd_target(label: str) -> str:
    uid = getattr(os, "getuid", lambda: 501)()
    return f"gui/{uid}/{label}"


def _read_pid_info(ctx: CtlContext) -> dict:
    try:
        data = json.loads(ctx.pid_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _launchd_job_pid(ctx: CtlContext) -> int | None:
    """PID of the loaded LaunchAgent job, or None if not loaded / not macOS."""
    if not IS_DARWIN:
        return None
    launchctl = _launchctl_bin()
    if not launchctl:
        return None
    try:
        proc = subprocess.run(
            [launchctl, "print", _launchd_target(_service_label(ctx))],
            capture_output=True, text=True, timeout=5,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    m = re.search(r"^\s*pid\s*=\s*(\d+)\s*$", proc.stdout or "", re.MULTILINE)
    return int(m.group(1)) if m else 0


def _launchd_managed(ctx: CtlContext) -> bool:
    """True only when launchd supervises THIS gateway's ctl directly.

    The loaded job's PID must be the ctl recorded in the pid file (or a
    verified ctl.py process when the pid file is missing). A legacy job
    running a wrapper script while a detached ctl supervises the gateway
    does NOT count: stop/restart then keep the direct behavior instead of
    kickstarting the wrapper and leaving the real gateway untouched.
    """
    job_pid = _launchd_job_pid(ctx)
    if not job_pid:
        return False
    sup_pid = int(_read_pid_info(ctx).get("supervisor_pid") or 0)
    if sup_pid:
        return job_pid == sup_pid
    return _pid_is_signet(job_pid, "ctl.py")


def _launchd_stop(ctx: CtlContext) -> None:
    launchctl = _launchctl_bin()
    target = _launchd_target(_service_label(ctx))
    proc = subprocess.run([launchctl, "bootout", target], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        print(f"[ERROR] launchctl bootout {target} failed: {(proc.stderr or proc.stdout).strip()[:250]}", file=sys.stderr)
        sys.exit(1)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and _http_code(ctx.local_health, timeout=1.0) == 200:
        time.sleep(0.3)
    print(f"[STOP] Signet stopped (launchd job {target} booted out).")


def _launchd_restart(ctx: CtlContext) -> None:
    launchctl = _launchctl_bin()
    target = _launchd_target(_service_label(ctx))
    old_sup = int(_read_pid_info(ctx).get("supervisor_pid") or 0)
    proc = subprocess.run([launchctl, "kickstart", "-k", target], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        print(f"[ERROR] launchctl kickstart -k {target} failed: {(proc.stderr or proc.stdout).strip()[:250]}", file=sys.stderr)
        sys.exit(1)
    # Wait for the NEW ctl (supervisor pid changes) plus a healthy gateway,
    # so a still-answering old gateway cannot fake success.
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        new_sup = int(_read_pid_info(ctx).get("supervisor_pid") or 0)
        if new_sup and new_sup != old_sup and _http_code(ctx.local_health, timeout=1.0) == 200:
            print(f"[RESTART] Signet is healthy ({ctx.local_health}, launchd {target}).")
            return
        time.sleep(0.3)
    print(f"[WARN] Signet kickstarted via launchd but {ctx.local_health} did not return 200 with a new supervisor within 20s; check {ctx.stderr_log}.", file=sys.stderr)
    sys.exit(1)


def _ensure_tailscale_serve(ctx: CtlContext, lg: logging.Logger) -> None:
    """Idempotently publish the gateway via `tailscale serve` (opt-in).

    Serve config persists across restarts, so this only repairs a lost
    config. Gated by SIGNET_TAILSCALE_SERVE=1 in signet.env: instances
    that never opted in (tests, extra homes) must not touch the shared
    tailnet serve mapping. Non-fatal: runs in a daemon thread retrying
    while tailscaled comes up at boot; the gateway starts regardless.
    """
    env_map = cfg.parse_env_file(ctx.env_file)
    flag = os.environ.get("SIGNET_TAILSCALE_SERVE", env_map.get("SIGNET_TAILSCALE_SERVE", ""))
    if flag.strip().lower() not in ("1", "true", "yes", "on"):
        return
    https_port = os.environ.get("SIGNET_TAILSCALE_SERVE_PORT", env_map.get("SIGNET_TAILSCALE_SERVE_PORT", "443")).strip() or "443"
    override = os.environ.get("SIGNET_TAILSCALE_BIN", "").strip()
    binary = override if (override and os.path.isabs(override)) else (shutil.which("tailscale") or "")
    if not binary or not os.access(binary, os.X_OK):
        lg.warning("SIGNET_TAILSCALE_SERVE=1 but no usable tailscale binary; serve not ensured.")
        return

    def _publish() -> None:
        for _ in range(12):
            try:
                status = subprocess.run([binary, "status"], capture_output=True, text=True, timeout=10)
                if status.returncode == 0:
                    proc = subprocess.run(
                        [binary, "serve", "--bg", f"--https={https_port}", f"http://127.0.0.1:{ctx.bind_port}"],
                        capture_output=True, text=True, timeout=15,
                    )
                    if proc.returncode == 0:
                        lg.info("tailscale serve ensured: https=%s -> 127.0.0.1:%d", https_port, ctx.bind_port)
                    else:
                        lg.warning("tailscale serve failed (config may already persist): %s", (proc.stderr or proc.stdout).strip()[:200])
                    return
            except Exception as exc:
                lg.warning("tailscale serve ensure error: %s", exc)
                return
            time.sleep(5)
        lg.warning("tailscale not ready after 60s; serve config left as-is.")

    threading.Thread(target=_publish, name="signet-serve-ensure", daemon=True).start()


def _discover_signet_pids() -> tuple[list[int], list[int]]:
    """Find (supervisor, server) PIDs by verified command line (POSIX pgrep)."""
    sup: list[int] = []
    srv: list[int] = []
    if IS_WIN:
        return sup, srv
    for pattern, script, bucket in (
        ("signet/ctl.py run", "ctl.py", sup),
        ("signet/server.py", "server.py", srv),
    ):
        try:
            out = subprocess.run(
                [cfg.resolve_system_binary("pgrep"), "-f", pattern], capture_output=True, text=True, timeout=5
            ).stdout
        except Exception:
            continue
        for tok in out.split():
            try:
                pid = int(tok)
            except ValueError:
                continue
            if pid != os.getpid() and _pid_alive(pid) and _pid_is_signet(pid, script):
                bucket.append(pid)
    return sup, srv


def stop(ctx: CtlContext) -> None:
    if _launchd_managed(ctx):
        _launchd_stop(ctx)
        return
    singleton_held = _is_singleton_held(ctx)
    if not ctx.pid_file.exists():
        code = _http_code(ctx.local_health)
        if code == 200:
            # Pid file lost (e.g. deleted by an exiting `signet up`) while the
            # gateway still runs: discover and stop the verified processes
            # instead of failing, so `signet restart` always works.
            sup_pids, srv_pids = _discover_signet_pids()
            if sup_pids or srv_pids:
                for pid in sup_pids:
                    _terminate_verified_pid(pid, wait_s=_stop_timeout_s() + 5.0, use_pgid=False)
                for pid in srv_pids:
                    if _pid_alive(pid):
                        _terminate_verified_pid(pid, wait_s=3.0, use_pgid=True)
                print("[STOP] Signet stopped (recovered without PID file).")
                return
            print(f"[WARN] No PID file at {ctx.pid_file}, but {ctx.local_health} is still responding (HTTP 200).")
            sys.exit(1)
        print("[STOP] Signet is not running (no PID file).")
        return

    try:
        data = json.loads(ctx.pid_file.read_text(encoding="utf-8"))
    except Exception:
        data = {}

    sup_pid = int(data.get("supervisor_pid") or 0)
    srv_pid = int(data.get("server_pid") or 0)
    tunnel_pid = int(data.get("tunnel_pid") or 0)
    launcher = str(data.get("launcher") or "")

    if not singleton_held:
        # Either launched via `signet up` (cli_up) or supervisor exited leaving an orphan.
        # Verify command line strictly before terminating to avoid killing reused PIDs.
        stopped_srv = False
        if srv_pid > 0 and srv_pid != os.getpid() and _pid_alive(srv_pid) and _pid_is_signet(srv_pid, "server.py"):
            _terminate_verified_pid(srv_pid, wait_s=3.5, use_pgid=True)
            stopped_srv = True
        if launcher == "cli_up" and tunnel_pid > 0 and _pid_alive(tunnel_pid):
            # Give `signet up` a brief moment to clean up cloudflared on its own exit.
            t_deadline = time.monotonic() + 0.6
            while time.monotonic() < t_deadline and _pid_alive(tunnel_pid):
                time.sleep(0.1)
            if _pid_alive(tunnel_pid) and _pid_is_cloudflared(tunnel_pid):
                _terminate_verified_pid(tunnel_pid, wait_s=2.0, use_pgid=True)
        ctx.pid_file.unlink(missing_ok=True)
        if stopped_srv:
            print("[STOP] Signet stopped.")
        else:
            print("[STOP] Cleaned stale PID file (supervisor was not running).")
        return

    # Terminate supervisor FIRST so it stops respawning and reaps its child cleanly.
    if sup_pid > 0 and sup_pid != os.getpid() and _pid_is_signet(sup_pid, "ctl.py"):
        # NEVER call os.killpg on supervisor_pid (it shares the caller's shell/CI process group).
        _terminate_verified_pid(sup_pid, wait_s=_stop_timeout_s() + 5.0, use_pgid=False)

    # Fallback: terminate verified server_pid if still alive.
    if srv_pid > 0 and srv_pid != os.getpid() and _pid_alive(srv_pid) and _pid_is_signet(srv_pid, "server.py"):
        _terminate_verified_pid(srv_pid, wait_s=3.0, use_pgid=True)

    ctx.pid_file.unlink(missing_ok=True)
    print("[STOP] Signet stopped.")


def restart(ctx: CtlContext) -> None:
    """Restart the gateway under its single supervisor.

    launchd-managed: kickstart the job (never spawn a detached ctl).
    Otherwise: stop, then launch a fresh detached supervisor.
    """
    if _launchd_managed(ctx):
        _launchd_restart(ctx)
        return
    stop(ctx)
    cmd = [sys.executable, str(Path(__file__).resolve()), "run", "--home", str(ctx.home_dir)]
    kwargs: dict[str, object] = {
        "cwd": str(ctx.home_dir),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if IS_WIN:
        kwargs["creationflags"] = CREATE_NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if _http_code(ctx.local_health) == 200:
            print(f"[RESTART] Signet is healthy ({ctx.local_health}).")
            return
        time.sleep(0.3)
    print(f"[WARN] Signet restarted but {ctx.local_health} did not return 200 within 12s; check {ctx.stderr_log}.", file=sys.stderr)
    sys.exit(1)


def status(ctx: CtlContext) -> None:
    pid_info = {}
    if ctx.pid_file.exists():
        try:
            pid_info = json.loads(ctx.pid_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    code = _http_code(ctx.local_health)
    print(f"home          : {ctx.home_dir}")
    print(f"env_file      : {ctx.env_file}")
    print(f"pid_info      : {pid_info or 'NONE'}")
    print(f"local /health : {code} ({ctx.local_health})")
    if IS_DARWIN:
        managed = _launchd_managed(ctx)
        print(f"supervisor    : {'launchd ' + _launchd_target(_service_label(ctx)) if managed else 'direct (not launchd-managed)'}")
    print(f"stderr_log    : {ctx.stderr_log}")
    if code != 200 and ctx.stderr_log.is_file():
        tail = _tail_lines(ctx.stderr_log, max_lines=5)
        if tail:
            print("recent_stderr :")
            for ln in tail:
                print(f"  {ln}")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ctl.py",
        description="Cross-platform supervisor for Signet",
    )
    parser.add_argument(
        "cmd",
        nargs="?",
        default="status",
        choices=("run", "status", "stop", "restart"),
        help="Supervisor action (default: status)",
    )
    parser.add_argument(
        "--home",
        default="",
        help="Isolated control-plane home directory (overrides SIGNET_HOME and SIGNET_ENV_FILE)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    ctx = _build_context(args.home)
    if args.cmd == "run":
        run_forever(ctx)
    elif args.cmd == "stop":
        stop(ctx)
    elif args.cmd == "restart":
        restart(ctx)
    elif args.cmd == "status":
        status(ctx)


if __name__ == "__main__":
    main()
