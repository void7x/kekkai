"""Run the KEKKAI dashboard on the local machine only."""
from __future__ import annotations

import os

from . import create_app


def main():
    if not os.environ.get("KEKKAI_EVIDENCE_DB"):
        raise SystemExit(
            "Set KEKKAI_EVIDENCE_DB to the existing evidence database file before launch."
        )
    app = create_app()
    app.run(host="127.0.0.1", port=8765, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
