from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.accept_p3_03_wsl import (
    _cgroup_empty,
    _cleanup_unit,
    _decode_host_text,
    _manager_issues,
    _process_state,
    _remove_preserved_runtime,
    _send_token_and_close_stdin,
    _usec,
    _worker_descendant_code,
)


def _valid_properties() -> dict[str, str]:
    return {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "running",
        "MainPID": "4321",
        "ControlGroup": "/system.slice/kekkai-p3-03-test.service",
        "Type": "exec",
        "DynamicUser": "yes",
        "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "",
        "Delegate": "no",
        "ProtectControlGroups": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "PrivateTmp": "yes",
        "MemoryAccounting": "yes",
        "MemoryMax": "1073741824",
        "MemorySwapMax": "0",
        "CPUQuotaPerSecUSec": "600ms",
        "CPUQuotaPeriodUSec": "100ms",
        "TasksMax": "32",
        "KillMode": "control-group",
        "LimitCORE": "0",
        "SendSIGKILL": "yes",
        "RuntimeDirectoryPreserve": "yes",
        "RemainAfterExit": "yes",
        "RuntimeMaxUSec": "5s",
        "TimeoutStopUSec": "1s",
    }


class WslAcceptanceHelperTests(unittest.TestCase):
    def test_windows_wsl_version_utf16le_output_is_decoded(self):
        raw = "WSL version: 2.7.12.0\r\nKernel version: 6.18.33.2\r\n".encode("utf-16-le")
        decoded = _decode_host_text(raw)
        self.assertIn("WSL version: 2.7.12.0", decoded)
        self.assertIn("Kernel version: 6.18.33.2", decoded)
        self.assertNotIn("\x00", decoded)

    def test_normal_exit_authorization_closes_systemd_run_stdin(self):
        class TrackingStream(io.BytesIO):
            written_before_close = None

            def close(self):
                self.written_before_close = self.getvalue()
                super().close()

        stream = TrackingStream()
        process = SimpleNamespace(stdin=stream)
        _send_token_and_close_stdin(process, b"X")
        self.assertEqual(stream.written_before_close, b"X")
        self.assertTrue(stream.closed)
        self.assertIsNone(process.stdin)

    def test_systemd_usec_parser_handles_systemd_time_suffixes(self):
        self.assertEqual(_usec("600ms"), 600_000)
        self.assertEqual(_usec("100ms"), 100_000)
        self.assertEqual(_usec("5s"), 5_000_000)
        self.assertEqual(_usec("1min"), 60_000_000)
        self.assertIsNone(_usec("infinity"))
        self.assertIsNone(_usec(""))

    def test_manager_policy_accepts_effective_cpu_quota_without_cpuaccounting(self):
        properties = _valid_properties()
        self.assertNotIn("CPUAccounting", properties)
        self.assertEqual(_manager_issues(properties, 5), [])

    def test_manager_policy_rejects_missing_or_weakened_effective_cpu_quota(self):
        properties = _valid_properties()
        properties["CPUQuotaPerSecUSec"] = "infinity"
        self.assertTrue(any("CPUQuotaPerSecUSec" in issue
                            for issue in _manager_issues(properties, 5)))

        properties = _valid_properties()
        properties["CPUQuotaPeriodUSec"] = "200ms"
        self.assertTrue(any("CPUQuotaPeriodUSec" in issue
                            for issue in _manager_issues(properties, 5)))

    def test_manager_policy_rejects_wrong_runtime_and_control_group(self):
        properties = _valid_properties()
        properties["RuntimeMaxUSec"] = "30s"
        properties["ControlGroup"] = "/user.slice/unsafe.service"
        issues = _manager_issues(properties, 5)
        self.assertTrue(any("RuntimeMaxUSec" in issue for issue in issues))
        self.assertTrue(any("ControlGroup" in issue for issue in issues))

    def test_cgroup_empty_requires_populated_zero_or_removed_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cgroup = "/system.slice/example.service"
            path = root / "system.slice" / "example.service"
            path.mkdir(parents=True)
            (path / "cgroup.events").write_text("populated 0\nfrozen 0\n")
            with patch("scripts.accept_p3_03_wsl.CGROUP_ROOT", root):
                self.assertTrue(_cgroup_empty(cgroup))
                (path / "cgroup.events").write_text("populated 1\nfrozen 0\n")
                self.assertFalse(_cgroup_empty(cgroup))
                self.assertFalse(_cgroup_empty("/system.slice/../escape.service"))
                (path / "cgroup.events").unlink()
                self.assertFalse(_cgroup_empty(cgroup))
                (path / "cgroup.events").write_text("populated 0\nfrozen 0\n")
                (path / "cgroup.events").unlink()
                path.rmdir()
                self.assertTrue(_cgroup_empty(cgroup))


    def test_cleanup_accepts_removed_cgroup_for_stopped_unit_without_runtime_dir(self):
        properties = {
            "LoadState": "loaded",
            "ActiveState": "failed",
            "ControlGroup": "",
            "MainPID": "0",
            "ControlPID": "0",
        }
        successful = SimpleNamespace(returncode=0, stderr=b"")
        with patch("scripts.accept_p3_03_wsl._properties", return_value=properties), \
             patch("scripts.accept_p3_03_wsl._run", return_value=successful) as run:
            okay, detail = _cleanup_unit("kekkai-test.service", "")
        self.assertTrue(okay, detail)
        commands = [call.args[0] for call in run.call_args_list]
        self.assertFalse(any("clean" in command for command in commands))
        self.assertTrue(any("reset-failed" in command for command in commands))

    def test_cleanup_does_not_accept_missing_cgroup_while_process_may_remain(self):
        properties = {
            "LoadState": "loaded",
            "ActiveState": "failed",
            "ControlGroup": "",
            "MainPID": "1234",
            "ControlPID": "0",
        }
        with patch("scripts.accept_p3_03_wsl._properties", return_value=properties):
            okay, detail = _cleanup_unit("kekkai-test.service", "")
        self.assertFalse(okay)
        self.assertIn("not confirmed stopped", detail)

    def test_cleanup_runs_runtime_clean_only_for_runtime_directory_units(self):
        properties = {
            "LoadState": "loaded",
            "ActiveState": "failed",
            "ControlGroup": "",
            "MainPID": "0",
            "ControlPID": "0",
        }
        successful = SimpleNamespace(returncode=0, stderr=b"")
        with patch("scripts.accept_p3_03_wsl._properties", return_value=properties), \
             patch("scripts.accept_p3_03_wsl._run", return_value=successful) as run:
            okay, detail = _cleanup_unit("kekkai-test.service", "", runtime_name="kekkai-p3-03-accept-012345abcdef-limits")
        self.assertTrue(okay, detail)
        commands = [call.args[0] for call in run.call_args_list]
        self.assertTrue(any("clean" in command for command in commands))

    def test_process_state_reports_missing_and_invalid_pid(self):
        self.assertEqual(_process_state(999999999), "gone")
        self.assertEqual(_process_state(0), "gone")

    def test_runtime_cleanup_refuses_unexpected_names_without_privilege(self):
        with patch("scripts.accept_p3_03_wsl._run") as run:
            okay, detail = _remove_preserved_runtime("not-a-kekkai-runtime")
        self.assertFalse(okay)
        self.assertIn("Refusing", detail)
        run.assert_not_called()

    def test_descendant_probe_includes_new_session_child(self):
        worker = _worker_descendant_code()
        self.assertIn("start_new_session=True", worker)
        self.assertIn("SIGTERM", worker)
        self.assertIn('"pids"', worker)


if __name__ == "__main__":
    unittest.main()
