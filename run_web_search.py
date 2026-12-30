"""Start a web search for missed stories when one is due.

The web search is off until it is switched on under Collection sources. Each
start checks whether a run is due for the runs a day set there, so cron can
start it every hour:

    30 * * * * cd /path/to/zsazsa && venv/bin/python run_web_search.py

A run that is already going, scheduled or started with Run now, keeps its
lock, and this start then does nothing.
"""

import logging
import sys

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from core.db import init_db
from core.logging_setup import setup_logging
from webapp import web_search

logger = logging.getLogger(__name__)


def main() -> int:
    setup_logging()
    init_db()
    values = web_search.settings()
    if not values["WEB_SEARCH_ENABLED"]:
        logger.debug("Web search is off")
        return 0
    reason = web_search.cannot_run(values)
    if reason:
        logger.warning("Web search is on but cannot run: %s", reason)
        return 1
    if not web_search.due(values):
        return 0
    try:
        web_search.run("schedule", triggered_by="cli")
    except web_search.Busy as exc:
        logger.info("%s", exc)
    except Exception:
        logger.exception("Web search run failed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
