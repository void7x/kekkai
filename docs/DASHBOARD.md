# KEKKAI local operator console

The Flask interface is a local operator console for the currently supported libpng 1.6.59 workflow. It is not a general-purpose scanner and does not claim that a crash is a vulnerability.

## Start the console

From the repository root, activate the project's virtual environment and install the dashboard dependency:

~~~bash
source .venv/bin/activate
python -m pip install -r requirements-dashboard.txt
~~~

Point the console at the existing P3 evidence store and launch it:

~~~bash
export KEKKAI_EVIDENCE_DB="/home/sahil/kekkai-work/evidence-store-p301/db/kekkai.db"
python -m dashboard
~~~

Open http://127.0.0.1:8765. The service binds to loopback only, disables Flask debug mode and the automatic reloader, and is intended for local research use.

## Operator workflows

### Command centre and AFL++ campaign

The command centre reads the checked-in targets/libpng/adapter.toml and the configured campaign volume. It displays target readiness, recent campaign directories, and live AFL++ fuzzer_stats values when they exist.

The **Run 300-second campaign** control starts the existing engine.fuzzing.campaign.run_campaign workflow. The browser must submit the exact phrase RUN LIBPNG CAMPAIGN; there is no automatic or page-load launch. The UI does not accept command lines, executable paths, arbitrary target names, or custom resource limits. Campaign duration, memory, timeout, target, source and storage identity come from the reviewed adapter. Kekkai performs the existing storage, build-provenance, preflight, harness-smoke and coverage checks before AFL++ starts.

The **Stop campaign** control sends SIGTERM to the dashboard worker. The existing Kekkai process-group handler performs bounded cleanup of the AFL++ process group. A worker operation is not considered complete until its result is recorded.

### Evidence import

The Campaigns page lists directories from the configured campaign volume and indicates whether a campaign is already registered in SQLite. A completed, failed or interrupted campaign can be selected for import. The worker calls the existing ingest_afl_campaign API with the repository-owned adapter and exact campaign directory. Its validation and original-artifact preservation checks remain authoritative.

The console never treats AFL queue entries as crash findings. Only imported crash and hang observations are listed in Evidence.

### Sanitizer replay

The Sanitizer replay page accepts only an imported observation and a completed diagnostic build matching that observation's target and version. The worker calls the existing bounded collect_sanitizer_evidence API for one testcase. That collector retains its systemd/cgroup boundary, cleanup checks and evidence recording.

A sanitizer marker is tool evidence, not proof of a defect or security impact.

## Process and data boundaries

- Dashboard query connections use SQLite mode=ro, query_only=ON and trusted_schema=OFF.
- Mutating operations run in a separate Python worker using fixed, repository-owned actions. They do not pass through a shell.
- The browser cannot submit command fragments, executable names, filesystem paths, environment variables or arbitrary configuration.
- Campaign runs are limited to the checked-in 300-second libpng adapter profile.
- Evidence import and sanitizer replay use the existing core APIs and their validation rules; the Flask process itself does not write database rows or artifacts.
- Worker logs and runtime metadata are kept in a private, user-owned directory adjacent to the evidence store, not in Git.
- Mutating API requests require a per-process CSRF token and same-origin request.
- Keep the service on localhost. Do not expose it through a public interface, port forward, or untrusted reverse proxy.
- The built-in Flask server is for local research and mentor demonstrations, not production deployment.

## Current capability boundaries

Available now:
- one supported libpng 1.6.59 adapter;
- bounded AFL++ run and stop controls;
- live status from AFL++'s own statistics file;
- evidence import into the SQLite/artifact store;
- one-observation ASan/UBSan replay through the existing collector.

Not implemented yet:
- testcase minimization;
- crash grouping;
- cross-version replay and comparison;
- automatic source-level root-cause or exploitability analysis;
- automatic zero-day discovery or vulnerability confirmation.

Do not report an empty evidence table as proof that a target is vulnerability-free. Kekkai reports only observations and conclusions supported by recorded evidence.
