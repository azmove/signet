"""Single-supervisor model: launchd owns ctl; flock; no detached ctl."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from signet import cli, ctl, service


def _ctx(home: Path, *, label: str = "com.azmove.signet-test") -> ctl.CtlContext:
    (home / "state").mkdir(parents=True, exist_ok=True)
    (home / "logs").mkdir(parents=True, exist_ok=True)
    env_file = home / "signet.env"
    env_file.write_text(f"SIGNET_PORT=8788\nSIGNET_SERVICE_LABEL={label}\n", encoding="utf-8")
    return ctl.CtlContext(
        home_dir=home,
        env_file=env_file,
        state_dir=home / "state",
        log_dir=home / "logs",
        pid_file=home / "state" / "signet.pid",
        stderr_log=home / "logs" / "signet_stderr.log",
        bind_port=8788,
        local_health="http://127.0.0.1:8788/health",
    )


def _completed(rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


class SingleSupervisorTests(unittest.TestCase):
    def test_lock_contention_second_acquire_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            first = ctl._acquire_singleton(ctx)
            self.assertIsNotNone(first)
            try:
                self.assertIsNone(ctl._acquire_singleton(ctx))
                self.assertTrue(ctl._is_singleton_held(ctx))
                self.assertTrue((ctx.state_dir / "signet.lock").exists())
            finally:
                ctl._release_singleton(first)
            self.assertFalse(ctl._is_singleton_held(ctx))

    def test_service_label_from_env_file_and_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td), label="com.example.custom")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SIGNET_SERVICE_LABEL", None)
                self.assertEqual(ctl._service_label(ctx), "com.example.custom")
            ctx.env_file.write_text("SIGNET_PORT=8788\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SIGNET_SERVICE_LABEL", None)
                self.assertEqual(ctl._service_label(ctx), ctl.DEFAULT_SERVICE_LABEL)

    def test_launchd_managed_requires_job_pid_is_ctl(self) -> None:
        # Runs on Linux CI too: no real launchctl there, so pin its path.
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            ctl, "_launchctl_bin", return_value="/bin/launchctl"
        ):
            ctx = _ctx(Path(td))
            ctx.pid_file.write_text(json.dumps({"supervisor_pid": 4242, "server_pid": 4243}), encoding="utf-8")
            with mock.patch.object(ctl, "IS_DARWIN", True), mock.patch.object(
                ctl.subprocess, "run", return_value=_completed(0, "state = running\n\tpid = 4242\n")
            ):
                self.assertTrue(ctl._launchd_managed(ctx))
            # Legacy wrapper job (start.sh) while detached ctl supervises:
            with mock.patch.object(ctl, "IS_DARWIN", True), mock.patch.object(
                ctl.subprocess, "run", return_value=_completed(0, "\tpid = 1111\n")
            ):
                self.assertFalse(ctl._launchd_managed(ctx))
            with mock.patch.object(ctl, "IS_DARWIN", True), mock.patch.object(
                ctl.subprocess, "run", return_value=_completed(1, "", "not loaded")
            ):
                self.assertFalse(ctl._launchd_managed(ctx))
            with mock.patch.object(ctl, "IS_DARWIN", False):
                self.assertFalse(ctl._launchd_managed(ctx))

    def test_restart_launchd_kickstarts_never_spawns_detached(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            ctx.pid_file.write_text(json.dumps({"supervisor_pid": 4242, "server_pid": 4243}), encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(cmd, **kw):
                calls.append(list(cmd))
                if cmd[1] == "kickstart":
                    ctx.pid_file.write_text(
                        json.dumps({"supervisor_pid": 5555, "server_pid": 5556}), encoding="utf-8"
                    )
                return _completed(0)

            with mock.patch.object(ctl, "_launchd_managed", return_value=True), mock.patch.object(
                ctl.subprocess, "run", side_effect=fake_run
            ), mock.patch.object(ctl.subprocess, "Popen") as popen, mock.patch.object(
                ctl, "_http_code", return_value=200
            ):
                ctl.restart(ctx)
            popen.assert_not_called()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1:3], ["kickstart", "-k"])
            self.assertTrue(calls[0][3].endswith("/com.azmove.signet-test"))

    def test_stop_launchd_bootouts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            calls: list[list[str]] = []

            def fake_run(cmd, **kw):
                calls.append(list(cmd))
                return _completed(0)

            with mock.patch.object(ctl, "_launchd_managed", return_value=True), mock.patch.object(
                ctl.subprocess, "run", side_effect=fake_run
            ), mock.patch.object(ctl, "_http_code", return_value=0):
                ctl.stop(ctx)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], "bootout")
            self.assertTrue(calls[0][2].endswith("/com.azmove.signet-test"))

    def test_serve_ensure_gated_off_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            lg = ctl._setup_log(ctx)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SIGNET_TAILSCALE_SERVE", None)
                with mock.patch.object(ctl.subprocess, "run") as run:
                    ctl._ensure_tailscale_serve(ctx, lg)
                    run.assert_not_called()

    def test_render_launchd_plist_single_supervisor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            with mock.patch.object(service, "_stable_signet_bin", return_value=None):
                plist = service.render_launchd_plist(home, task_name="com.azmove.signet-test")
            self.assertIn("<string>com.azmove.signet-test</string>", plist)
            self.assertIn("ctl.py</string>", plist)
            self.assertIn("<string>run</string>", plist)
            self.assertIn("<key>ExitTimeOut</key>", plist)
            self.assertIn("<key>EnvironmentVariables</key>", plist)
            self.assertIn("/Applications/Tailscale.app/Contents/MacOS", plist)
            self.assertIn("<key>SIGNET_SERVICE_LABEL</key>", plist)
            self.assertIn("<key>ThrottleInterval</key>", plist)
            self.assertIn("<integer>10</integer>", plist)
            self.assertIn("Library/Logs/signet.log", plist)
            self.assertIn("<key>RunAtLoad</key>", plist)
            self.assertIn("<key>KeepAlive</key>", plist)
            self.assertNotIn("start.sh", plist)

    def test_cleanup_pid_file_simplified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "signet.pid"
            # Own supervisor + expected server: deleted even though the
            # recorded server pid is alive (no health/alive symptom layers).
            pid_file.write_text(
                json.dumps({"supervisor_pid": os.getpid(), "server_pid": os.getpid(), "port": 8788}),
                encoding="utf-8",
            )
            cli._cleanup_pid_file(pid_file, expected_server_pid=os.getpid())
            self.assertFalse(pid_file.exists())
            # Supervisor mismatch: kept.
            pid_file.write_text(
                json.dumps({"supervisor_pid": os.getpid() + 99999, "server_pid": 123, "port": 8788}),
                encoding="utf-8",
            )
            cli._cleanup_pid_file(pid_file, expected_server_pid=123)
            self.assertTrue(pid_file.exists())
            # Expected-server mismatch: kept.
            cli._cleanup_pid_file(pid_file, expected_server_pid=456)
            self.assertTrue(pid_file.exists())


if __name__ == "__main__":
    unittest.main()


class SupervisorHardeningTests(unittest.TestCase):
    def test_plist_prefers_stable_signet_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(service, "_stable_signet_bin", return_value="/Users/x/.local/bin/signet"):
                plist = service.render_launchd_plist(Path(td), task_name="com.azmove.signet-test")
            self.assertIn("<string>/Users/x/.local/bin/signet</string>", plist)
            self.assertIn("<string>supervise</string>", plist)
            self.assertNotIn("site-packages", plist)
            self.assertNotIn("ctl.py", plist)

    def test_supervise_execs_ctl_run_in_place(self) -> None:
        with mock.patch.object(cli.os, "execv", side_effect=SystemExit(0)) as execv, self.assertRaises(SystemExit):
            cli.main(["supervise", "--home", "/tmp/h"])
        _exe, argv = execv.call_args[0]
        self.assertTrue(argv[1].endswith("ctl.py"))
        self.assertEqual(argv[2:], ["run", "--home", "/tmp/h"])

    @unittest.skipIf(ctl.IS_WIN, "fcntl lock")
    def test_legacy_lock_held_blocks_and_free_is_removed(self) -> None:
        import fcntl

        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            legacy = ctx.state_dir / f"signet_{ctx.bind_port}.lock"
            with legacy.open("a+") as old_ctl:
                fcntl.flock(old_ctl, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertIsNone(ctl._acquire_singleton(ctx))
            handle = ctl._acquire_singleton(ctx)
            try:
                self.assertIsNotNone(handle)
                self.assertFalse(legacy.exists())
            finally:
                ctl._release_singleton(handle)

    def test_reclaim_orphan_server_only_when_supervisor_dead(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = _ctx(Path(td))
            lg = ctl._setup_log(ctx)
            ctx.pid_file.write_text(json.dumps({"supervisor_pid": 4242, "server_pid": 4243}), encoding="utf-8")
            alive = {4242: False, 4243: True}
            with mock.patch.object(ctl, "_pid_alive", side_effect=lambda p: alive.get(p, False)), mock.patch.object(
                ctl, "_pid_is_signet", return_value=True
            ), mock.patch.object(ctl, "_terminate_verified_pid") as term:
                ctl._reclaim_orphan_server(ctx, lg)
                term.assert_called_once()
                self.assertEqual(term.call_args[0][0], 4243)
                term.reset_mock()
                alive[4242] = True  # live supervisor owns it: leave alone
                ctl._reclaim_orphan_server(ctx, lg)
                term.assert_not_called()

    def test_stop_timeout_exceeds_server_drain_and_fits_exit_timeout(self) -> None:
        from signet import server

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SIGNET_STOP_TIMEOUT", None)
            self.assertGreater(ctl._stop_timeout_s(), server.GRACEFUL_SHUTDOWN_S + 2)
            self.assertLess(ctl._stop_timeout_s() + 5, 30)  # plist ExitTimeOut

    def test_server_sets_shutdown_event_on_signal(self) -> None:
        import asyncio
        import signal as _signal

        import uvicorn

        from signet import server

        async def _run() -> None:
            ev = asyncio.Event()
            srv = server._make_server(uvicorn.Config(app=lambda *a: None), ev)
            srv._signet_loop = asyncio.get_running_loop()
            srv.handle_exit(_signal.SIGTERM, None)
            await asyncio.wait_for(ev.wait(), timeout=1.0)
            self.assertTrue(srv.should_exit)

        asyncio.run(_run())


class AllowlistReloadTests(unittest.TestCase):
    def test_same_mtime_edit_is_seen(self) -> None:
        from signet import ts_identity

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "allowlist.json"
            path.write_text(json.dumps({"nodes": [{"node": "a.example.ts.net", "node_id": "nA", "public_key": "x"}]}))
            al = ts_identity.Allowlist(path)
            self.assertIsNotNone(al.lookup("a.example.ts.net"))
            st = path.stat()
            # Revoke, then restore the old mtime (cp -p, coarse timestamps).
            path.write_text(json.dumps({"nodes": []}))
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertIsNone(al.lookup("a.example.ts.net"))
