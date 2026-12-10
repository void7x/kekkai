"""Fixed command worker for the KEKKAI local operator console."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from engine.adapters.config import load_adapter_config
from engine.fuzzing.campaign import run_campaign
from engine.evidence.afl_ingest import ingest_afl_campaign
from engine.evidence.sanitizer import collect_sanitizer_evidence

UID = re.compile(r"^campaign-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
OBSERVATION_UID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("campaign", "import", "sanitizer"):
        command = sub.add_parser(name)
        command.add_argument("--database", required=True)
        if name == "import":
            command.add_argument("--campaign-uid", required=True)
        if name == "sanitizer":
            command.add_argument("--observation-uid", required=True)
            command.add_argument("--diagnostic-build-id", required=True, type=int)
    args = parser.parse_args()

    database = Path(args.database)
    if (not database.is_absolute() or database.name != "kekkai.db"
            or database.parent.name != "db" or not database.is_file()
            or database.is_symlink()):
        print("Worker refused an unsupported evidence database path.", file=sys.stderr)
        return 2
    evidence_root = database.parent.parent.resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    config_path = root / "targets" / "libpng" / "adapter.toml"

    try:
        config = load_adapter_config(config_path, root)
        if args.action == "campaign":
            result = run_campaign(config, root)
            print(json.dumps({
                "campaign_uid": result.campaign_id,
                "status": result.status.value,
                "started_at": result.started_at,
                "ended_at": result.ended_at,
                "exit_code": result.exit_code,
                "message": result.message,
            }, sort_keys=True))
            return 0 if result.status.value == "completed" else 1
        elif args.action == "import":
            if not UID.fullmatch(args.campaign_uid):
                raise ValueError("Invalid campaign UID.")
            campaign_dir = config.target.output_parent / args.campaign_uid
            if campaign_dir.is_symlink() or not campaign_dir.is_dir():
                raise ValueError("Campaign directory is unavailable.")
            result = ingest_afl_campaign(campaign_dir, config_path, evidence_root)
            print(json.dumps({
                "campaign_uid": result.campaign_uid,
                "crashes": result.crash_count,
                "hangs": result.hang_count,
                "artifacts": result.artifact_count,
                "total_bytes": result.total_bytes,
            }, sort_keys=True))
        elif args.action == "sanitizer":
            if not OBSERVATION_UID.fullmatch(args.observation_uid):
                raise ValueError("Invalid observation UID.")
            if args.diagnostic_build_id <= 0:
                raise ValueError("Invalid diagnostic build ID.")
            result = collect_sanitizer_evidence(
                evidence_root, args.diagnostic_build_id, args.observation_uid,
                project_root=root,
            )
            print(json.dumps({
                "run_uid": result.run_uid,
                "execution_status": result.execution_status,
                "assessment": result.assessment,
            }, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"KEKKAI worker action failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
