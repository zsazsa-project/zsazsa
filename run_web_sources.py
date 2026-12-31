"""Read the web sources switched on under Collection sources, and send the
scraper the links they have not sent before. cron can start it every hour:

    45 * * * * cd /path/to/zsazsa && venv/bin/python run_web_sources.py

A run that is already going keeps its lock, and this start then does nothing.
"""

import logging
import sys

from core.db import init_db
from core.logging_setup import setup_logging
from webapp import web_sources
from webapp.utils import scraper_enabled

logger = logging.getLogger(__name__)


def main() -> int:
    setup_logging()
    init_db()
    if not web_sources.to_read():
        logger.debug("No web source is switched on")
        return 0
    if not scraper_enabled():
        logger.warning("A web source is on, but there is no scraper to send its links to")
        return 1
    try:
        web_sources.run("schedule", triggered_by="cli")
    except web_sources.Busy as exc:
        logger.info("%s", exc)
    except Exception:
        logger.exception("Web sources run failed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
