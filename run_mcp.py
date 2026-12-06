"""Run zsazsa's MCP server over stdio, for an analyst's AI client.

The client starts it, on the zsazsa host or over ssh, with the analyst's own
MISP authkey in ZSAZSA_MISP_AUTHKEY:

    venv/bin/python run_mcp.py

stdout belongs to the MCP protocol, so the log goes to the log file and stderr.
See "MCP server" in README.md for the client configuration.
"""

import logging
import os
from pathlib import Path

# The data paths in config are relative to the zsazsa directory, and a client
# may start the server from anywhere.
os.chdir(Path(__file__).resolve().parent)

import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

import config
from core.db import init_db
from core.logging_setup import setup_logging
from mcp_server.server import build_server
from webapp import audit

logger = logging.getLogger(__name__)


def main() -> None:
    setup_logging()
    # Made once the log is set up: the MCP SDK sets up a log handler of its own
    # when a server is made, unless there is one already.
    server = build_server()
    init_db()
    audit.init()
    logger.info("MCP server starting over stdio")
    if not getattr(config, "MCP_ENABLED", False):
        logger.info("The MCP server is switched off under Settings, System, MCP server: every call is refused")
    server.run("stdio")


if __name__ == "__main__":
    main()
