"""Local operator actions for the KEKKAI console.

Only fixed, project-owned worker commands are exposed. The Flask process never
accepts shell fragments, arbitrary paths, or command names from the browser.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.adapters.config import load_adapter_config

_UID = re.compile(r"^campaign-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
_OBSERVATION_UID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LOCK = threading.Lock()
_TASK: dict[str, Any] | None = None
_MAX_METADATA_BYTES = 1024 * 1024
_MAX_STATS_BYTES = 64 * 1024
_MAX_LOG_BYTES = 256 * 1024


class OperatorError(RuntimeError):
    """An operator action could not safely be started."""


def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def database_path(raw: str | os.PathLike[str] | None) -> Path:
    if not raw:
        raise OperatorError("KEKKAI_EVIDENCE_DB is not configured.")
    path = Path(raw).expanduser()
    if not path.is_absolute() or path.name != "kekkai.db" or path.parent.name != "db":
        raise OperatorError("Evidence database path is not a supported KEKKAI store.")
    try:
        resolved = path.resolve(strict=True)
        root = resolved.parent.parent
        if not root.is_dir() or resolved.is_symlink() or not resolved.is_file():
            raise OperatorError("Evidence database is unavailable.")
        return resolved
    except (OSError, RuntimeError, ValueError) as exc:
        raise OperatorError("Evidence database is unavailable.") from exc


def evidence_root(raw: str | os.PathLike[str] | None) -> Path:
    return database_path(raw).parent.parent


def adapter_config():
    root = project_root()
    path = root / "targets" / "libpng" / "adapter.toml"
    return load_adapter_config(path, root)


def _runtime_directory(raw_db_path: str | os.PathLike[str] | None) -> Path:
    root = evidence_root(raw_db_path)
    parent = root.parent
    runtime = parent / (root.name + ".dashboard-runtime")
    if parent.is_symlink() or root.is_symlink() or runtime.is_symlink():
        raise OperatorError("Dashboard runtime path contains a symlink.")
    try:
        if not runtime.exists():
            os.mkdir(runtime, 0o700)
        info = runtime.stat(follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise OperatorError("Dashboard runtime directory must be user-owned with mode 0700.")
    except OSError as exc:
        raise OperatorError("Cannot prepare the private dashboard runtime directory.") from exc
    return runtime


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_METADATA_BYTES:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, UnicodeError, ValueError):
        return None


def _parse_stats(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        return {}
    try:
        if path.stat().st_size > _MAX_STATS_BYTES:
            return {}
        values: dict[str, Any] = {}
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            key, raw = line.split(":", 1)
            raw = raw.strip()
            if key in {"execs_done", "execs_per_sec", "paths_total", "pending_total",
                       "saved_crashes", "saved_hangs", "exec_timeout", "stability",
                       "bitmap_cvg", "corpus_count", "cycles_done"}:
                try:
                    values[key] = float(raw.rstrip("%")) if "." in raw or key in {"stability", "bitmap_cvg"} else int(raw)
                except ValueError:
                    values[key] = raw[:64]
            elif key == "last_update":
                values[key] = raw[:64]
        return values
    except OSError:
        return {}


def disk_campaigns(raw_db_path: str | os.PathLike[str] | None) -> list[dict[str, Any]]:
    config = adapter_config()
    parent = config.target.output_parent
    if parent.is_symlink() or not parent.is_dir():
        return []
    campaigns: list[dict[str, Any]] = []
    try:
        entries_with_times = []
        for entry in parent.iterdir():
            try:
                info = entry.lstat()
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                entries_with_times.append((info.st_mtime_ns, entry))
        entries = [
            entry for _, entry in sorted(
                entries_with_times, key=lambda item: item[0], reverse=True
            )
        ]
    except OSError:
        return []
    for directory in entries[:100]:
        if not _UID.fullmatch(directory.name) or directory.is_symlink() or not directory.is_dir():
            continue
        metadata = _read_json(directory / "campaign.json")
        if not metadata or metadata.get("campaign_id") != directory.name:
            continue
        afl_stats = _parse_stats(directory / "afl-output" / "default" / "fuzzer_stats")
        campaigns.append({
            "campaign_uid": directory.name,
            "status": str(metadata.get("status", "unknown"))[:32],
            "started_at": metadata.get("started_at"),
            "ended_at": metadata.get("ended_at"),
            "message": str(metadata.get("message", ""))[:240],
            "duration_seconds": metadata.get("limits", {}).get("duration_seconds")
                if isinstance(metadata.get("limits"), dict) else None,
            "exit_code": metadata.get("exit_code"),
            "stats": afl_stats,
            "has_stats": bool(afl_stats),
            "directory_ready_for_import": metadata.get("status") in {"completed", "failed", "interrupted"},
        })
    return campaigns


def _tail_log(path: Path) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - _MAX_LOG_BYTES))
            return stream.read(_MAX_LOG_BYTES).decode("utf-8", errors="replace")[-12000:]
    except OSError:
        return ""


def task_snapshot() -> dict[str, Any]:
    global _TASK
    with _LOCK:
        if _TASK is None:
            return {"active": False, "action": None, "status": "idle", "log": ""}
        process = _TASK["process"]
        exit_code = process.poll()
        running = exit_code is None
        log_path = _TASK["log_path"]
        return {
            "active": running,
            "action": _TASK["action"],
            "status": "running" if running else ("completed" if exit_code == 0 else "failed"),
            "started_at": _TASK["started_at"],
            "exit_code": exit_code,
            "campaign_uid": _TASK.get("campaign_uid"),
            "log": _tail_log(log_path),
            "can_stop": running and _TASK["action"] == "campaign",
        }


def _start_worker(action: str, raw_db_path: str | os.PathLike[str] | None,
                  extra_args: tuple[str, ...] = (), campaign_uid: str | None = None) -> dict[str, Any]:
    global _TASK
    db_file = database_path(raw_db_path)
    runtime = _runtime_directory(db_file)
    with _LOCK:
        if _TASK is not None and _TASK["process"].poll() is None:
            raise OperatorError("Another KEKKAI operation is already running.")
        if action == "campaign":
            for item in disk_campaigns(db_file):
                if item["status"] == "running":
                    raise OperatorError("A campaign is already marked running in the campaign store.")
        log_path = runtime / f"{action}-{secrets.token_hex(8)}.log"
        command = [sys.executable, "-m", "dashboard.worker", action,
                   "--database", str(db_file), *extra_args]
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        try:
            with log_path.open("xb") as log:
                os.chmod(log_path, 0o600)
                process = subprocess.Popen(
                    command,
                    cwd=project_root(),
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    shell=False,
                    close_fds=True,
                    start_new_session=True,
                    env=env,
                )
        except (OSError, ValueError) as exc:
            raise OperatorError("Could not start the KEKKAI worker.") from exc
        _TASK = {
            "action": action,
            "process": process,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "log_path": log_path,
            "campaign_uid": campaign_uid,
        }
        return task_snapshot_unlocked()


def task_snapshot_unlocked() -> dict[str, Any]:
    if _TASK is None:
        return {"active": False, "status": "idle"}
    process = _TASK["process"]
    return {
        "active": process.poll() is None,
        "action": _TASK["action"],
        "status": "running" if process.poll() is None else "finished",
        "started_at": _TASK["started_at"],
        "campaign_uid": _TASK.get("campaign_uid"),
    }


def start_campaign(raw_db_path: str | os.PathLike[str] | None) -> dict[str, Any]:
    # Campaign duration and resource bounds come only from the checked-in adapter.
    config = adapter_config()
    if config.limits.duration_seconds != 300:
        raise OperatorError("The console is configured for the reviewed 300-second campaign profile only.")
    return _start_worker("campaign", raw_db_path)


def start_import(raw_db_path: str | os.PathLike[str] | None, campaign_uid: str) -> dict[str, Any]:
    if not isinstance(campaign_uid, str) or not _UID.fullmatch(campaign_uid):
        raise OperatorError("Invalid campaign identifier.")
    config = adapter_config()
    folder = config.target.output_parent / campaign_uid
    if folder.is_symlink() or not folder.is_dir():
        raise OperatorError("Campaign directory is unavailable.")
    metadata = _read_json(folder / "campaign.json")
    if not metadata or metadata.get("campaign_id") != campaign_uid:
        raise OperatorError("Campaign metadata is unavailable or does not match.")
    if metadata.get("status") == "running":
        raise OperatorError("A running campaign cannot be imported.")
    return _start_worker("import", raw_db_path, ("--campaign-uid", campaign_uid), campaign_uid)


def start_sanitizer(raw_db_path: str | os.PathLike[str] | None,
                    observation_uid: str, diagnostic_build_id: int) -> dict[str, Any]:
    if not isinstance(observation_uid, str) or not _OBSERVATION_UID.fullmatch(observation_uid):
        raise OperatorError("Invalid observation identifier.")
    if type(diagnostic_build_id) is not int or diagnostic_build_id <= 0:
        raise OperatorError("Select a valid diagnostic build.")
    return _start_worker(
        "sanitizer", raw_db_path,
        ("--observation-uid", observation_uid, "--diagnostic-build-id", str(diagnostic_build_id))
    )


def stop_campaign() -> dict[str, Any]:
    with _LOCK:
        if _TASK is None or _TASK["action"] != "campaign":
            raise OperatorError("There is no dashboard-managed campaign to stop.")
        process = _TASK["process"]
        if process.poll() is not None:
            raise OperatorError("The campaign worker has already finished.")
        process.terminate()
        return {"status": "stop_requested", "message": "SIGTERM sent to the worker; Kekkai will stop its child process group."}


def console_snapshot(connection, raw_db_path: str | os.PathLike[str] | None) -> dict[str, Any]:
    from . import data
    campaigns = disk_campaigns(raw_db_path)
    stored = data.list_campaigns(connection)
    imported = {row["campaign_uid"] for row in stored}
    for item in campaigns:
        item["imported"] = item["campaign_uid"] in imported
        stats = item["stats"]
        item["executions"] = stats.get("execs_done")
        item["rate"] = stats.get("execs_per_sec")
        item["coverage"] = stats.get("bitmap_cvg")
        item["corpus"] = stats.get("corpus_count", stats.get("paths_total"))
        item["crashes"] = stats.get("saved_crashes")
        item["hangs"] = stats.get("saved_hangs")
    running = next((item for item in campaigns if item["status"] == "running"), None)
    config = adapter_config()
    build = config.build
    build_metadata = _read_json(build.build_dir / "build.json") if build else None
    build_status = build_metadata.get("status") if build_metadata else "not_registered"
    return {
        "target": {
            "name": config.target.name,
            "version": config.target.version,
            "fuzzer": config.fuzzer.expected_version,
            "duration_seconds": config.limits.duration_seconds,
            "memory_mib": config.limits.memory_mib,
            "timeout_ms": config.limits.timeout_ms,
            "seed_directory_available": config.target.seed_dir.is_dir(),
            "source_available": config.target.source_dir.is_dir(),
            "harness_available": config.target.harness_binary.is_file(),
            "build_status": build_status,
        },
        "counts": data.get_overview(connection)["counts"],
        "campaigns": campaigns,
        "active_campaign": running,
        "task": task_snapshot(),
        "recent_observations": data.list_observations(connection)[:8],
    }
