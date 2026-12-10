# KEKKAI local dashboard

The dashboard is a read-only Flask interface over an existing KEKKAI evidence database. It does not run builds, fuzzing campaigns, sanitizer replays, ingestion, or database migrations.

## Requirements

- Python 3.11 or newer
- An existing KEKKAI schema version 2 SQLite evidence database
- The repository checkout on `feature/mentor-review-dashboard`

## Launch

From the repository root, activate the project's Python environment if you use one, then install the dashboard dependency:

```bash
python -m pip install -r requirements-dashboard.txt
```

Set the path to the existing database and launch:

```bash
export KEKKAI_EVIDENCE_DB="/absolute/path/to/evidence-store/db/kekkai.db"
python -m dashboard
```

Open `http://127.0.0.1:8765` in a browser. The server binds to loopback only, disables Flask debug mode and the automatic reloader, and does not expose a remote listening interface.

To stop the server, press Ctrl+C in the terminal.

## Sections

- **Overview:** stored row counts and the latest recorded campaign.
- **Campaigns:** campaign metadata and recorded execution counters.
- **Targets & Builds:** target/version counts and build provenance.
- **Evidence:** imported crash/hang observations and original artifact hashes.
- **Sanitizer Analysis:** persisted replay attempts and their recorded assessments.
- **Project Progress:** documented implementation milestones and known incomplete work.

Lists are capped at the latest 100 rows. The dashboard displays missing values as “Not recorded” rather than treating them as zero. An empty observations table is not represented as a successful fuzzing result or as a vulnerability count.

## Safety boundaries

- SQLite is opened with `mode=ro`, `query_only=ON`, and `trusted_schema=OFF`.
- The dashboard does not mutate the database or evidence artifacts.
- No arbitrary command execution, file browsing, artifact download, or campaign controls are provided.
- Keep the service bound to localhost. Do not expose it through a public interface or an untrusted reverse proxy.
- The built-in Flask server is intended for a local mentor demonstration, not production hosting.
