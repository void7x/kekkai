#!/usr/bin/env python3
"""Run harmless, real WSL/systemd acceptance probes for KEKKAI P3-03.

This gate never imports or executes an evidence-store testcase. It verifies the
system-managed service boundary with generated Python workers and a temporary
read-only text file. It does not replace collector/database acceptance tests.
"""
from __future__ import annotations

import json
import os
import re
import resource
import shutil
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SUDO = Path("/usr/bin/sudo")
SYSTEMD_RUN = Path("/usr/bin/systemd-run")
SYSTEMCTL = Path("/usr/bin/systemctl")
PYTHON = Path("/usr/bin/python3")
CGROUP_ROOT = Path("/sys/fs/cgroup")
BASE_PROPERTIES = (
    "LoadState", "ActiveState", "SubState", "Result", "MainPID", "ControlPID", "ControlGroup",
    "MemoryCurrent", "MemoryPeak", "MemorySwapCurrent", "CPUUsageNSec", "TasksCurrent",
    "Type", "DynamicUser", "NoNewPrivileges", "CapabilityBoundingSet", "Delegate",
    "ProtectControlGroups", "ProtectSystem", "ProtectHome", "PrivateTmp",
    "MemoryAccounting", "MemoryMax", "MemorySwapMax", "CPUQuotaPerSecUSec",
    "CPUQuotaPeriodUSec", "TasksMax", "KillMode", "LimitCORE", "SendSIGKILL",
    "RuntimeDirectoryPreserve", "RemainAfterExit", "RuntimeMaxUSec", "TimeoutStopUSec",
)
ACTIVE_UNITS: set[str] = set()
INTERRUPTED = False


class AcceptanceError(RuntimeError):
    pass


def _signal_handler(signum: int, _frame: Any) -> None:
    global INTERRUPTED
    INTERRUPTED = True
    raise KeyboardInterrupt(f"received signal {signum}")


def _decode_host_text(raw: bytes) -> str:
    """Decode text emitted by Windows interop, including UTF-16LE stdout."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace").strip("\x00\r\n ")
    if b"\x00" in raw[:128]:
        return raw.decode("utf-16-le", errors="replace").strip("\x00\r\n ")
    return raw.decode("utf-8", errors="replace").strip()


def _run(
    argv: list[str],
    *,
    timeout: float = 5,
    privileged: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    command = ([str(SUDO), "-n"] if privileged else []) + argv
    try:
        result = subprocess.run(
            command,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            shell=False,
            close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AcceptanceError(f"Command failed to complete: {command[0]}: {exc}") from exc
    if check and result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-1500:]
        raise AcceptanceError(f"Command exited {result.returncode}: {command!r}: {detail}")
    return result


def _properties(unit: str) -> dict[str, str]:
    argv = [str(SYSTEMCTL), "show", "--no-pager"]
    argv.extend("--property=" + name for name in BASE_PROPERTIES)
    argv.append(unit)
    result = _run(argv, privileged=True, check=False)
    if result.returncode != 0:
        return {"show_error": result.stderr.decode("utf-8", errors="replace")[:1500]}
    parsed: dict[str, str] = {}
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def _usec(value: str | None) -> int | None:
    if not value:
        return None
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|min|h|d)", value)
    if not match:
        return None
    number = float(match.group(1))
    multiplier = {
        "ns": 0.001, "us": 1, "µs": 1, "ms": 1000,
        "s": 1_000_000, "min": 60_000_000,
        "h": 3_600_000_000, "d": 86_400_000_000,
    }[match.group(2)]
    result = number * multiplier
    return int(result) if result.is_integer() else None


def _manager_issues(properties: dict[str, str], runtime_seconds: int) -> list[str]:
    expected = {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "running",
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
        "MemorySwapMax": "0",
        "TasksMax": "32",
        "KillMode": "control-group",
        "LimitCORE": "0",
        "SendSIGKILL": "yes",
        "RuntimeDirectoryPreserve": "yes",
        "RemainAfterExit": "yes",
    }
    issues = []
    for key, wanted in expected.items():
        if properties.get(key) != wanted:
            issues.append(f"{key}: expected {wanted!r}, got {properties.get(key)!r}")
    try:
        memory_max = int(properties.get("MemoryMax", ""))
    except ValueError:
        memory_max = -1
    if memory_max != 1024 * 1024 * 1024:
        issues.append(f"MemoryMax: expected 1073741824, got {properties.get('MemoryMax')!r}")
    if _usec(properties.get("CPUQuotaPerSecUSec")) != 600_000:
        issues.append(f"CPUQuotaPerSecUSec: got {properties.get('CPUQuotaPerSecUSec')!r}")
    if _usec(properties.get("CPUQuotaPeriodUSec")) != 100_000:
        issues.append(f"CPUQuotaPeriodUSec: got {properties.get('CPUQuotaPeriodUSec')!r}")
    if _usec(properties.get("RuntimeMaxUSec")) != runtime_seconds * 1_000_000:
        issues.append(f"RuntimeMaxUSec: expected {runtime_seconds}s, got {properties.get('RuntimeMaxUSec')!r}")
    if _usec(properties.get("TimeoutStopUSec")) != 1_000_000:
        issues.append(f"TimeoutStopUSec: expected 1s, got {properties.get('TimeoutStopUSec')!r}")
    try:
        main_pid = int(properties.get("MainPID", "0"))
    except ValueError:
        main_pid = 0
    if main_pid <= 1:
        issues.append(f"MainPID is not a live service process: {properties.get('MainPID')!r}")
    if not properties.get("ControlGroup", "").startswith("/system.slice/"):
        issues.append(f"Unexpected ControlGroup: {properties.get('ControlGroup')!r}")
    return issues


def _snapshot_parent_cgroups() -> dict[str, dict[str, str]]:
    snapshot: dict[str, dict[str, str]] = {}
    for relative in (Path("."), Path("system.slice")):
        directory = CGROUP_ROOT / relative
        values: dict[str, str] = {}
        for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max"):
            path = directory / name
            try:
                values[name] = path.read_text(encoding="ascii").strip()
            except OSError:
                values[name] = "<unavailable>"
        snapshot[str(relative)] = values
    return snapshot


def _cgroup_empty(cgroup: str | None) -> bool:
    if not cgroup or not cgroup.startswith("/system.slice/") or ".." in Path(cgroup).parts:
        return False
    path = CGROUP_ROOT / cgroup.lstrip("/")
    if not path.exists():
        return True
    try:
        events = (path / "cgroup.events").read_text(encoding="ascii")
    except OSError:
        return False
    return "populated 0" in events.splitlines()


def _read_json_line(process: subprocess.Popen[bytes], timeout: float) -> dict[str, Any]:
    if process.stdout is None:
        raise AcceptanceError("systemd-run stdout pipe is unavailable")
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout):
            raise AcceptanceError("Timed out waiting for the harmless worker readiness report")
        line = process.stdout.readline()
    finally:
        selector.close()
    if not line:
        if process.poll() is not None and process.stderr is not None:
            detail = process.stderr.read().decode("utf-8", errors="replace")[-1500:]
            raise AcceptanceError(f"systemd-run exited before worker readiness: {detail}")
        raise AcceptanceError("Worker closed its output before sending readiness")
    try:
        value = json.loads(line)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AcceptanceError(f"Worker emitted an invalid readiness report: {line!r}") from exc
    if not isinstance(value, dict):
        raise AcceptanceError("Worker readiness report is not a JSON object")
    return value


def _start_service(
    unit: str,
    worker_code: str,
    runtime_seconds: int,
    *,
    runtime_name: str | None = None,
    bind_source: Path | None = None,
    bind_destination: Path | None = None,
    worker_args: tuple[str, ...] = (),
) -> subprocess.Popen[bytes]:
    argv = [
        str(SYSTEMD_RUN), "--system", "--quiet", "--pipe",
        "--unit=" + unit, "--service-type=exec",
    ]
    properties = [
        "DynamicUser=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "Delegate=no",
        "ProtectControlGroups=strict",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "MemoryAccounting=yes",
        "MemoryMax=1G",
        "MemorySwapMax=0",
        "CPUQuota=60%",
        "CPUQuotaPeriodSec=100ms",
        "TasksMax=32",
        f"RuntimeMaxSec={runtime_seconds}s",
        "KillMode=control-group",
        "TimeoutStopSec=1s",
        "SendSIGKILL=yes",
        "LimitCORE=0",
        "RuntimeDirectoryPreserve=yes",
        "RemainAfterExit=yes",
    ]
    if runtime_name:
        properties.extend((
            f"RuntimeDirectory={runtime_name}",
            "RuntimeDirectoryMode=0700",
        ))
    if bind_source is not None and bind_destination is not None:
        properties.append(f"BindReadOnlyPaths={bind_source}:{bind_destination}")
    if runtime_name:
        properties.append(f"WorkingDirectory=/run/{runtime_name}")
    argv.extend("--property=" + value for value in properties)
    argv.extend((str(PYTHON), "-c", worker_code, *worker_args))
    try:
        process = subprocess.Popen(
            [str(SUDO), "-n", *argv],
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            bufsize=0,
        )
    except OSError as exc:
        raise AcceptanceError(f"Cannot start systemd-run: {exc}") from exc
    ACTIVE_UNITS.add(unit)
    return process


def _send_token_and_close_stdin(process: Any, token: bytes) -> None:
    """Send the worker's one-byte authorization, then close systemd-run stdin."""
    stream = process.stdin
    if stream is None:
        raise AcceptanceError("Service authorization pipe is unavailable")
    try:
        stream.write(token)
        stream.flush()
    finally:
        stream.close()
        process.stdin = None


def _wait_for_normal_exit(unit: str, timeout: float = 8) -> dict[str, str]:
    """Wait for a RemainAfterExit service to finish its worker while still loaded."""
    deadline = time.monotonic() + timeout
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        last = _properties(unit)
        if last.get("LoadState") == "not-found":
            raise AcceptanceError("Transient unit unloaded before normal exit could be verified")
        if last.get("Result") == "success" and last.get("SubState") == "exited":
            return last
        if last.get("ActiveState") in ("failed", "inactive"):
            raise AcceptanceError(f"Service stopped without a successful normal exit: {last!r}")
        time.sleep(0.1)
    raise AcceptanceError(f"Harmless worker did not reach successful exited state: {last!r}")


def _stop_loaded_unit(unit: str) -> None:
    """Stop the RemainAfterExit unit so systemd-run --pipe can close its descriptors."""
    stopped = _run([str(SYSTEMCTL), "stop", unit], privileged=True, timeout=10, check=False)
    if stopped.returncode != 0:
        current = _properties(unit)
        if current.get("LoadState") != "not-found":
            detail = stopped.stderr.decode("utf-8", errors="replace")[-1000:]
            raise AcceptanceError(f"systemctl stop failed for {unit}: {detail}")


def _finish_pipe(process: subprocess.Popen[bytes], token: bytes | None, timeout: float = 8) -> tuple[int, bytes, bytes]:
    if process.stdin is not None:
        try:
            if token:
                process.stdin.write(token)
                process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            process.stdin.close()
            process.stdin = None
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AcceptanceError("systemd-run pipe did not close after the service stopped")
    return process.returncode, stdout, stderr


def _process_state(pid: int) -> str:
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return "gone"
    except OSError as exc:
        return f"unreadable:{exc}"
    tail = raw.rsplit(")", 1)[-1].strip().split()
    if not tail:
        return "unreadable"
    state = tail[0]
    return "zombie" if state == "Z" else state


def _wait_for_result(unit: str, expected: str, timeout: float) -> dict[str, str]:
    deadline = time.monotonic() + timeout
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        last = _properties(unit)
        if last.get("Result") == expected and last.get("ActiveState") not in ("active", "deactivating"):
            return last
        if last.get("LoadState") == "not-found":
            break
        time.sleep(0.2)
    raise AcceptanceError(
        f"Unit did not reach Result={expected!r} and a stopped state; last properties={last!r}"
    )


def _remove_preserved_runtime(runtime_name: str) -> tuple[bool, str | None]:
    """Remove only this runner's verified DynamicUser RuntimeDirectory residue."""
    if not re.fullmatch(r"kekkai-p3-03-accept-[0-9a-f]{12}-limits", runtime_name):
        return False, f"Refusing unexpected runtime directory name: {runtime_name!r}"
    helper = r'''
import os, pathlib, stat, sys
name = sys.argv[1]
if name != pathlib.Path(name).name or not name.startswith("kekkai-p3-03-accept-") or not name.endswith("-limits"):
    raise RuntimeError("unexpected runtime directory name")
link = pathlib.Path("/run") / name
target = pathlib.Path("/run/private") / name
link_exists = os.path.lexists(link)
target_exists = os.path.lexists(target)
if not link_exists and not target_exists:
    print("absent")
    raise SystemExit(0)
if link_exists:
    link_info = os.lstat(link)
    if not stat.S_ISLNK(link_info.st_mode) or link_info.st_uid != 0:
        raise RuntimeError("runtime compatibility path is not the expected root-owned symlink")
    if os.readlink(link) != f"private/{name}":
        raise RuntimeError("runtime compatibility symlink target does not match this attempt")
if target_exists:
    target_info = os.lstat(target)
    if (not stat.S_ISDIR(target_info.st_mode) or stat.S_ISLNK(target_info.st_mode)
            or target_info.st_uid == 0 or stat.S_IMODE(target_info.st_mode) != 0o700):
        raise RuntimeError("private runtime target is not the expected non-root-owned mode-0700 directory")
    with os.scandir(target) as entries:
        names = sorted(entry.name for entry in entries)
    if names not in ([], ["input.txt"]):
        raise RuntimeError(f"unexpected private runtime contents: {names!r}")
    if names == ["input.txt"]:
        placeholder = target / "input.txt"
        info = os.lstat(placeholder)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size != 0 or info.st_nlink != 1):
            raise RuntimeError("bind-mount placeholder is not the expected empty root-owned input.txt")
        os.unlink(placeholder)
    os.rmdir(target)
if link_exists:
    os.unlink(link)
for directory in (pathlib.Path("/run/private"), pathlib.Path("/run")):
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        pass
print("removed")
'''
    result = _run(
        [str(PYTHON), "-c", helper, runtime_name],
        privileged=True, timeout=5, check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-1000:]
        return False, f"Guarded RuntimeDirectory cleanup refused or failed: {detail}"
    return True, None


def _cleanup_unit(
    unit: str, original_cgroup: str | None, runtime_name: str | None = None,
) -> tuple[bool, str | None]:
    try:
        current = _properties(unit)
        if current.get("LoadState") == "not-found":
            if original_cgroup and not _cgroup_empty(original_cgroup):
                return False, f"Unit is gone but its recorded cgroup is not empty: {original_cgroup}"
            if runtime_name:
                removed, detail = _remove_preserved_runtime(runtime_name)
                if not removed:
                    return False, detail
            ACTIVE_UNITS.discard(unit)
            return True, None
        if current.get("ActiveState") not in ("inactive", "failed"):
            stopped = _run([str(SYSTEMCTL), "stop", unit], privileged=True, timeout=10, check=False)
            if stopped.returncode != 0:
                return False, stopped.stderr.decode("utf-8", errors="replace")[:1000]
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            current = _properties(unit)
            if current.get("LoadState") == "not-found" or current.get("ActiveState") in ("inactive", "failed"):
                break
            time.sleep(0.2)
        if current.get("LoadState") != "not-found":
            cgroup = original_cgroup or current.get("ControlGroup")
            if cgroup:
                if not _cgroup_empty(cgroup):
                    return False, f"Service cgroup is not verified empty: {cgroup!r}"
            else:
                # systemd may remove the cgroup and clear ControlGroup as soon
                # as a failed transient service is fully stopped. Accept that
                # state only when both manager PIDs are zero and the unit is
                # already inactive/failed.
                stopped = current.get("ActiveState") in ("inactive", "failed")
                no_manager_process = current.get("MainPID") == "0" and current.get("ControlPID") == "0"
                if not (stopped and no_manager_process):
                    return False, "Unit has no verifiable cgroup but is not confirmed stopped"
            # Runtime cleanup is relevant only to units that created a
            # RuntimeDirectory. Other transient services have nothing to clean.
            if runtime_name:
                clean = _run(
                    [str(SYSTEMCTL), "clean", "--what=runtime", unit],
                    privileged=True, timeout=8, check=False,
                )
                if clean.returncode != 0:
                    return False, clean.stderr.decode("utf-8", errors="replace")[:1000]
            reset = _run(
                [str(SYSTEMCTL), "reset-failed", unit],
                privileged=True, timeout=5, check=False,
            )
            if reset.returncode not in (0, 1):
                return False, reset.stderr.decode("utf-8", errors="replace")[:1000]
        if runtime_name:
            removed, detail = _remove_preserved_runtime(runtime_name)
            if not removed:
                return False, detail
        ACTIVE_UNITS.discard(unit)
        return True, None
    except AcceptanceError as exc:
        return False, str(exc)


def _worker_resource_code() -> str:
    return r'''
import errno, json, os, resource, sys
from pathlib import Path

destination = Path(sys.argv[1])
expected_content = sys.argv[2].encode()
checks, details = {}, {}
cgroup_readings = {}
def check(name, okay, detail):
    checks[name] = bool(okay)
    details[name] = str(detail)

def unescape(value):
    return (value.replace(r"\040", " ").replace(r"\011", "\t")
            .replace(r"\012", "\n").replace(r"\134", "\\"))

try:
    resolved = destination.resolve(strict=True)
    matches = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 10 and unescape(fields[4]) == str(resolved):
            matches.append(fields)
    check("readonly_bind_present", bool(matches), f"{resolved}, mounts={len(matches)}")
    if matches:
        options = matches[-1][5].split(",")
        check("readonly_bind_option", "ro" in options, options)
        check("readonly_bind_content", resolved.read_bytes() == expected_content, "content matched")
        try:
            fd = os.open(resolved, os.O_WRONLY | os.O_CLOEXEC)
        except OSError as exc:
            check("readonly_bind_write_denied",
                  exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM), repr(exc))
        else:
            os.close(fd)
            check("readonly_bind_write_denied", False, "write open unexpectedly succeeded")
except Exception as exc:
    check("readonly_bind_present", False, f"{type(exc).__name__}: {exc}")

try:
    cgroup_mount = None
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if len(fields) > 6 and fields[4] == "/sys/fs/cgroup" and "-" in fields:
            separator = fields.index("-")
            if fields[separator + 1] == "cgroup2":
                cgroup_mount = fields[5].split(",")
            break
    check("cgroup_v2_read_only", cgroup_mount is not None and "ro" in cgroup_mount, cgroup_mount)
    rows = [line.split("::", 1)[1] for line in Path("/proc/self/cgroup").read_text().splitlines()
            if line.startswith("0::")]
    check("cgroup_namespace_isolated", rows == ["/"], rows)
    if rows == ["/"]:
        base = Path("/sys/fs/cgroup")
        values = {
            "memory": (base / "memory.max").read_text().strip(),
            "swap": (base / "memory.swap.max").read_text().strip(),
            "cpu": (base / "cpu.max").read_text().strip(),
            "tasks": (base / "pids.max").read_text().strip(),
        }
        for name in ("memory.current", "memory.peak", "memory.events", "memory.events.local",
                     "memory.swap.current", "cpu.stat", "pids.current", "pids.events"):
            try:
                cgroup_readings[name] = (base / name).read_text().strip()
            except OSError as exc:
                cgroup_readings[name] = f"unavailable: {exc}"
        check("memory_events_available", "memory.events" in cgroup_readings
              and not cgroup_readings["memory.events"].startswith("unavailable:"),
              cgroup_readings.get("memory.events"))
        check("memory_limit", values["memory"] == "1073741824", values["memory"])
        check("swap_limit", values["swap"] == "0", values["swap"])
        check("cpu_limit", values["cpu"] == "60000 100000", values["cpu"])
        check("task_limit", values["tasks"] == "32", values["tasks"])
        blocked, unexpected = 0, []
        for name in ("cgroup.procs", "cgroup.threads", "cgroup.subtree_control"):
            try:
                fd = os.open(base / name, os.O_WRONLY | os.O_CLOEXEC)
            except OSError as exc:
                if exc.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
                    blocked += 1
                else:
                    unexpected.append(f"{name}: {exc}")
            else:
                os.close(fd)
                unexpected.append(f"{name}: write open succeeded")
        check("ancestor_controls_protected", blocked == 3 and not unexpected,
              f"blocked={blocked}, unexpected={unexpected}")
except Exception as exc:
    check("cgroup_effective_limits", False, f"{type(exc).__name__}: {exc}")

try:
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status[key] = value.strip()
    capability_names = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    zero_caps = all(int(status.get(name, "1"), 16) == 0 for name in capability_names)
    check("non_root", os.getuid() != 0 and os.geteuid() != 0, os.geteuid())
    check("zero_capabilities", zero_caps, {name: status.get(name) for name in capability_names})
    check("no_new_privileges", status.get("NoNewPrivs") == "1", status.get("NoNewPrivs"))
    check("unlimited_address_space",
          resource.getrlimit(resource.RLIMIT_AS) == (resource.RLIM_INFINITY, resource.RLIM_INFINITY),
          resource.getrlimit(resource.RLIMIT_AS))
    check("core_dumps_disabled",
          resource.getrlimit(resource.RLIMIT_CORE) == (0, 0),
          resource.getrlimit(resource.RLIMIT_CORE))
except Exception as exc:
    check("process_restrictions", False, f"{type(exc).__name__}: {exc}")

report = {"checks": checks, "details": details, "cgroup_readings": cgroup_readings,
          "failed_checks": sorted(name for name, okay in checks.items() if not okay)}
report["overall"] = "PASS" if not report["failed_checks"] else "FAIL"
print(json.dumps(report, sort_keys=True), flush=True)
token = sys.stdin.buffer.read(1)
sys.exit(0 if token == b"X" else 3)
'''


def _worker_descendant_code() -> str:
    return r'''
import json, os, signal, subprocess, sys, time
child_code = "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"
child = subprocess.Popen([sys.executable, "-c", child_code])
setsid_child = subprocess.Popen([sys.executable, "-c", child_code], start_new_session=True)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print(json.dumps({"ready": True, "pids": [os.getpid(), child.pid, setsid_child.pid]}), flush=True)
while True:
    time.sleep(1)
'''


def _probe_environment() -> dict[str, Any]:
    osrelease = Path("/proc/sys/kernel/osrelease").read_text(encoding="ascii").strip()
    kernel = _run(["/usr/bin/uname", "-r"]).stdout.decode().strip()
    systemd = _run([str(SYSTEMCTL), "--version"]).stdout.decode("utf-8", errors="replace").splitlines()[0]
    pid1 = Path("/proc/1/comm").read_text(encoding="ascii").strip()
    if os.geteuid() == 0:
        raise AcceptanceError("Run this acceptance script as the normal WSL user, never as root")
    if "microsoft" not in osrelease.lower() and "wsl" not in osrelease.lower():
        raise AcceptanceError(f"This acceptance gate must run inside WSL 2; kernel={osrelease!r}")
    if pid1 != "systemd":
        raise AcceptanceError(f"PID 1 is not systemd: {pid1!r}")
    if not SYSTEMD_RUN.is_file() or not PYTHON.is_file() or not SUDO.is_file():
        raise AcceptanceError("Required system executables are missing under /usr/bin")
    if not (CGROUP_ROOT / "cgroup.controllers").is_file():
        raise AcceptanceError("The unified cgroup v2 hierarchy is unavailable")
    _run(["/usr/bin/true"], privileged=True)
    _run([str(SYSTEMCTL), "show-environment"], privileged=True)
    user_manager = _run([str(SYSTEMCTL), "--user", "is-system-running"], check=False)
    user_status = (user_manager.stdout.decode("utf-8", errors="replace").strip()
                   or user_manager.stderr.decode("utf-8", errors="replace").strip())
    user_manager_reachable = bool(user_status) and "offline" not in user_status.lower() \
                             and "failed to connect" not in user_status.lower()
    wsl_version = None
    wsl_version_error = None
    wsl_executable = shutil.which("wsl.exe")
    if wsl_executable:
        try:
            version_result = subprocess.run(
                [wsl_executable, "--version"], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=5, check=False, shell=False, close_fds=True,
            )
            if version_result.returncode == 0:
                wsl_version = _decode_host_text(version_result.stdout)[:2000]
            else:
                wsl_version_error = _decode_host_text(version_result.stdout)[:500]
        except (OSError, subprocess.TimeoutExpired) as exc:
            wsl_version_error = str(exc)[:500]
    return {
        "kernel": kernel,
        "kernel_release": osrelease,
        "pid1": pid1,
        "systemd": systemd,
        "cgroup_v2": True,
        "noninteractive_sudo": True,
        "user_manager_reachable": user_manager_reachable,
        "user_manager_status": user_status,
        "wsl_version": wsl_version,
        "wsl_version_error": wsl_version_error,
        "wsl_conf": Path("/etc/wsl.conf").read_text(encoding="utf-8").strip()
                    if Path("/etc/wsl.conf").is_file() else "not present",
    }


def _run_resource_and_normal_exit(run_id: str, source: Path, baseline: dict) -> dict[str, Any]:
    unit = f"kekkai-p3-03-accept-{run_id}-limits.service"
    runtime_name = f"kekkai-p3-03-accept-{run_id}-limits"
    destination = Path("/run") / runtime_name / "input.txt"
    expected = "KEKKAI_P3_03_READ_ONLY_ACCEPTANCE\n"
    process = None
    cgroup = None
    result: dict[str, Any] = {"name": "resource_boundary_and_normal_exit"}
    try:
        process = _start_service(
            unit, _worker_resource_code(), 5,
            runtime_name=runtime_name, bind_source=source, bind_destination=destination,
            worker_args=(str(destination), expected),
        )
        worker = _read_json_line(process, 8)
        if worker.get("overall") != "PASS":
            raise AcceptanceError(f"Worker boundary checks failed: {worker!r}")
        properties = _properties(unit)
        cgroup = properties.get("ControlGroup")
        issues = _manager_issues(properties, 5)
        if issues:
            raise AcceptanceError("System-manager policy mismatch: " + "; ".join(issues))
        _send_token_and_close_stdin(process, b"X")
        final = _wait_for_normal_exit(unit, timeout=8)
        # RemainAfterExit=yes deliberately keeps the unit loaded after its worker
        # exits. Stop that exact unit before waiting for systemd-run --pipe to close.
        _stop_loaded_unit(unit)
        return_code, _stdout, stderr = _finish_pipe(process, None)
        if return_code != 0:
            raise AcceptanceError(f"Harmless worker did not exit normally: {return_code}; {stderr[-1000:]!r}")
        if final.get("Result") != "success" or final.get("SubState") != "exited":
            raise AcceptanceError(f"Normal service exit was not recorded: {final!r}")
        result.update({"status": "PASS", "worker_checks": worker["checks"],
                       "cgroup_readings": worker.get("cgroup_readings", {}),
                       "manager_policy_and_counters": properties,
                       "normal_exit_result": final.get("Result")})
    except Exception as exc:
        result["status"] = "FAIL"
        result["detail"] = f"{type(exc).__name__}: {exc}"[:2000]
    finally:
        okay, detail = _cleanup_unit(unit, cgroup, runtime_name)
        result["cleanup"] = "PASS" if okay else "FAIL"
        if detail:
            result["cleanup_detail"] = detail
        result["parent_cgroups_unchanged"] = _snapshot_parent_cgroups() == baseline
        if not result["parent_cgroups_unchanged"]:
            result["status"] = "FAIL"
            result["parent_cgroup_after"] = _snapshot_parent_cgroups()
        if not okay:
            result["status"] = "FAIL"
    return result


def _run_descendant_stop(run_id: str, runtime_seconds: int, *, timeout_mode: bool) -> dict[str, Any]:
    suffix = "timeout" if timeout_mode else "explicit-stop"
    unit = f"kekkai-p3-03-accept-{run_id}-{suffix}.service"
    process = None
    cgroup = None
    pids: list[int] = []
    result: dict[str, Any] = {"name": suffix}
    try:
        process = _start_service(unit, _worker_descendant_code(), runtime_seconds)
        ready = _read_json_line(process, 8)
        if ready.get("ready") is not True:
            raise AcceptanceError(f"Descendant worker did not become ready: {ready!r}")
        pids = [int(pid) for pid in ready.get("pids", [])]
        if len(pids) != 3 or any(pid <= 1 for pid in pids):
            raise AcceptanceError(f"Unexpected descendant PID report: {ready!r}")
        initial = _properties(unit)
        cgroup = initial.get("ControlGroup")
        issues = _manager_issues(initial, runtime_seconds)
        if issues:
            raise AcceptanceError("System-manager policy mismatch: " + "; ".join(issues))
        if timeout_mode:
            final = _wait_for_result(unit, "timeout", 15)
            if final.get("LoadState") != "not-found":
                _stop_loaded_unit(unit)
        else:
            _stop_loaded_unit(unit)
            final = _properties(unit)
            if final.get("LoadState") != "not-found" and final.get("ActiveState") not in ("inactive", "failed"):
                raise AcceptanceError(f"Explicit stop did not finish: {final!r}")
        states = {str(pid): _process_state(pid) for pid in pids}
        live = {pid: state for pid, state in states.items() if state not in ("gone", "zombie")}
        if live:
            raise AcceptanceError(f"Processes survived service stop: {live!r}")
        if not _cgroup_empty(cgroup):
            raise AcceptanceError(f"Service cgroup did not reach populated=0: {cgroup!r}")
        _finish_pipe(process, None, timeout=8)
        result.update({
            "status": "PASS",
            "result": final.get("Result"),
            "process_states": states,
            "cgroup_populated": "0 or cgroup removed",
            "kill_mode": initial.get("KillMode"),
            "timeout_stop": initial.get("TimeoutStopUSec"),
        })
    except Exception as exc:
        result["status"] = "FAIL"
        result["detail"] = f"{type(exc).__name__}: {exc}"[:2000]
    finally:
        okay, detail = _cleanup_unit(unit, cgroup)
        result["cleanup"] = "PASS" if okay else "FAIL"
        if detail:
            result["cleanup_detail"] = detail
        if not okay:
            result["status"] = "FAIL"
    return result


def main() -> int:
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    report: dict[str, Any] = {
        "schema_version": 1,
        "scope": "harmless WSL/systemd boundary tests only; no imported testcase is opened or executed",
        "collector_signal_handling": "not exercised by this manager-boundary script",
        "tests": [],
    }
    source_path: Path | None = None
    try:
        environment = _probe_environment()
        report["environment"] = environment
        baseline = _snapshot_parent_cgroups()
        descriptor, raw_path = tempfile.mkstemp(prefix="kekkai-p3-03-readonly-", suffix=".txt", dir="/var/tmp")
        source_path = Path(raw_path)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(b"KEKKAI_P3_03_READ_ONLY_ACCEPTANCE\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(source_path, 0o644)
        run_id = uuid.uuid4().hex[:12]

        for probe in (
            lambda: _run_resource_and_normal_exit(run_id, source_path, baseline),
            lambda: _run_descendant_stop(run_id, 5, timeout_mode=False),
            lambda: _run_descendant_stop(run_id, 5, timeout_mode=True),
        ):
            item = probe()
            report["tests"].append(item)
            if item.get("status") != "PASS" or item.get("cleanup") != "PASS":
                raise AcceptanceError(
                    "WSL acceptance probe failed: "
                    + json.dumps(item, sort_keys=True)[:3000]
                )

        report["parent_cgroups_unchanged_final"] = _snapshot_parent_cgroups() == baseline
        report["collector_signal_handling"] = (
            "not exercised; a real collector interruption requires a registered harmless observation"
        )
        failures = [
            item for item in report["tests"]
            if item.get("status") != "PASS" or item.get("cleanup") != "PASS"
            or item.get("parent_cgroups_unchanged") is False
        ]
        if not report["parent_cgroups_unchanged_final"]:
            failures.append({"name": "parent_cgroup_snapshot", "status": "FAIL"})
        report["overall"] = "PASS" if not failures else "FAIL"
        report["failed_tests"] = [item.get("name", "unknown") for item in failures]
    except KeyboardInterrupt as exc:
        report["overall"] = "INTERRUPTED"
        report["detail"] = str(exc)
    except Exception as exc:
        report["overall"] = "BLOCKED"
        report["detail"] = f"{type(exc).__name__}: {exc}"
    finally:
        if source_path is not None:
            try:
                source_path.unlink()
                report["temporary_source_removed"] = True
            except OSError as exc:
                report["temporary_source_removed"] = False
                report["temporary_source_cleanup_error"] = str(exc)
        for unit in list(ACTIVE_UNITS):
            cleanup_ok, cleanup_detail = _cleanup_unit(unit, None)
            if not cleanup_ok:
                report.setdefault("cleanup_failures", []).append({
                    "unit": unit, "detail": cleanup_detail,
                })
                report["overall"] = "FAIL"
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("overall") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
