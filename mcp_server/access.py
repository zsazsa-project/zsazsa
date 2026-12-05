"""Who is calling the MCP server, and which records it may hand out.

The analyst's own MISP authkey says who is asking. The server asks the webapp
MISP about it on every tool call, so a revoked key or a disabled account stops
working at once, and the answer gives the email address for the audit log. The
key does not narrow what the analyst sees: the records are read with zsazsa's
own keys, so the server shows what the web interface shows.

MCP_MAX_TLP caps what leaves the server, because anything it returns can reach
the model the analyst's client uses.
"""

import logging
import os

import config
import requests

from webapp import misp_store
from webapp.collection_cache import event_tlp

logger = logging.getLogger(__name__)

AUTHKEY_ENV = "ZSAZSA_MISP_AUTHKEY"
_TIMEOUT_S = 10


class AccessDenied(Exception):
    """The caller could not be established, so nothing is returned."""


def caller_email(authkey: str | None = None) -> str:
    """The email address of the MISP user the authkey belongs to.

    Raises AccessDenied when there is no key, MISP does not accept it, the
    account is disabled, or MISP cannot be asked.
    """
    key = (os.environ.get(AUTHKEY_ENV, "") if authkey is None else authkey).strip()
    if not key:
        raise AccessDenied(f"No MISP authkey: set {AUTHKEY_ENV} in the MCP client configuration.")
    try:
        resp = requests.get(f"{config.MISP_WEBAPP_URL.rstrip('/')}/users/view/me.json",
                            headers={"Authorization": key, "Accept": "application/json"},
                            timeout=_TIMEOUT_S, verify=config.MISP_WEBAPP_VERIFYCERT, allow_redirects=False)
    except requests.RequestException as exc:
        logger.warning("MCP: could not ask MISP who the authkey belongs to: %s", exc)
        raise AccessDenied("MISP could not be reached to check the authkey.") from exc
    if resp.status_code != 200:
        raise AccessDenied("MISP did not accept the authkey.")
    try:
        body = resp.json()
    except ValueError:
        raise AccessDenied("MISP did not answer the authkey check as expected.") from None
    user = body.get("User") if isinstance(body, dict) and not body.get("errors") else None
    if not isinstance(user, dict):
        raise AccessDenied("MISP did not accept the authkey.")
    if user.get("disabled") in (True, 1, "1"):
        raise AccessDenied("The MISP account of this authkey is disabled.")
    email = str(user.get("email") or "").strip()
    if not email:
        raise AccessDenied("MISP did not say whose authkey this is.")
    return email


def ceiling() -> str:
    """The most restrictive TLP the server hands out, from MCP_MAX_TLP.

    A value that names no TLP level fails closed, to clear.
    """
    raw = getattr(config, "MCP_MAX_TLP", "amber")
    level = misp_store._tlp_level(raw)
    if level is None:
        logger.warning("MCP_MAX_TLP %r names no TLP level; handing out TLP:CLEAR only", raw)
        return "clear"
    return level


def allowed(tlp: str) -> bool:
    """Whether a record of this TLP may be handed out. A value that names no
    level counts as red."""
    return misp_store._tlp_cleared(ceiling(), tlp)


def story_tlp(tag_names) -> str:
    """A collected event's TLP: its strictest TLP tag, amber when it has none."""
    return event_tlp(list(tag_names))


def product_tlp(tag_names, stored: str = "") -> str:
    """A product's TLP: the strictest of its TLP tags and the TLP its form
    stored, amber when it has neither."""
    levels = [t for t in tag_names if t.lower().startswith("tlp:")]
    if stored:
        levels.append(stored)
    return misp_store.strictest_tlp(levels) if levels else "amber"
