"""The calls the MCP server makes to zsazsa's own API, for the records it writes.

The API is asked rather than the store, so a record made from an AI client
passes the same checks and permissions as one from any other tool, and the web
application, a process of its own, starts matching events against a new
requirement at once.
The calls are signed with the analyst's own key and go to the web application
on this host, at the address and port run_webapp.py listens on.
"""

import ipaddress
import logging
import os

import config
import requests

from mcp_server.access import AUTHKEY_ENV

logger = logging.getLogger(__name__)

# A requirement with a long scope takes a MISP call for each scope item.
_TIMEOUT = 120


class ApiError(Exception):
    """The API refused the call or could not be reached. The text is for the analyst."""


def _address() -> str:
    """The API of the web application on this host. ZSAZSA_BIND has to be an IP
    address: the certificate is not checked, which is safe for an address of
    this host but not for a name that could resolve to another one."""
    scheme = "https" if getattr(config, "SSL_ENABLED", False) else "http"
    bind = os.environ.get("ZSAZSA_BIND") or "0.0.0.0"
    # docker/setup.sh takes localhost for 127.0.0.1 as well.
    bind = "127.0.0.1" if bind == "localhost" else bind
    try:
        ip = ipaddress.ip_address(bind)
    except ValueError:
        raise ApiError(f"ZSAZSA_BIND is {bind}, which is not an IP address. Give the MCP server the address "
                       "the web application listens on, such as 127.0.0.1.") from None
    if ip.is_unspecified:
        ip = ipaddress.ip_address("::1" if ip.version == 6 else "127.0.0.1")
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    port = os.environ.get("ZSAZSA_PORT") or getattr(config, "PORT", 5000)
    return f"{scheme}://{host}:{port}/api/v1"


def call(method: str, path: str, body: dict | None = None, **query) -> dict:
    """The API's JSON answer to a call. An export is text, and comes back as {"markdown": text}."""
    if not getattr(config, "API_ENABLED", False):
        raise ApiError("The API is switched off in zsazsa, under Settings, Connections, API. "
                       "This tool needs it; only the searches work without.")
    try:
        with requests.Session() as session:
            # The call stays on this host, so no proxy from the environment.
            session.trust_env = False
            # The certificate is for zsazsa's public name, not for this address.
            reply = session.request(method, _address() + path, json=body, verify=False, timeout=_TIMEOUT,
                                    params={k: v for k, v in query.items() if v != ""}, allow_redirects=False,
                                    headers={"Authorization": os.environ.get(AUTHKEY_ENV, "").strip()})
    except requests.Timeout as exc:
        logger.warning("MCP: the API did not answer %s %s in time: %s", method, path, exc)
        raise ApiError("zsazsa did not answer in time. "
                       "A change may have been made: look before trying again.") from None
    except requests.RequestException as exc:
        logger.warning("MCP: could not reach the API: %s", exc)
        raise ApiError("The zsazsa web application cannot be reached on this host. Is it running?") from None
    if reply.status_code == 204:
        return {"done": True}
    if reply.ok and reply.headers.get("Content-Type", "").startswith("text/markdown"):
        return {"markdown": reply.text}
    try:
        answer = reply.json()
        if reply.ok:
            return answer
        message = answer["error"]["message"]
    except (ValueError, KeyError, TypeError):
        message = f"The zsazsa web application answered {reply.status_code}, which is no answer of its API."
    raise ApiError(message)
