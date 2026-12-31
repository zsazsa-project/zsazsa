"""Markdown defaults for new flash intel alerts, not prompts or executable templates."""

import logging
from pathlib import Path

from webapp.models import TLP_LEVELS

logger = logging.getLogger(__name__)
DIRECTORY = Path(__file__).resolve().parents[1] / "zsazsatemplates" / "flash_intel"
MAX_BYTES = 64 * 1024
FIELDS = {
    "Summary": "summary",
    "Action required": "action_required",
    "Immediate actions": "actions_immediate",
    "Near-term actions": "actions_near_term",
    "Intelligence gaps": "intelligence_gaps",
    "TLP": "tlp",
}


def _parse(text):
    """One title followed by optional, non-repeating sections. Keep Markdown inside them."""
    lines = text.strip().splitlines()
    if not lines or not lines[0].startswith("# ") or not lines[0][2:].strip():
        raise ValueError("expected a # title")
    sections = {}
    field = None
    for line in lines[1:]:
        if line.startswith("## "):
            field = FIELDS.get(line[3:].strip())
            if not field or field in sections:
                raise ValueError("unknown or repeated section")
            sections[field] = []
        elif line.startswith("# ") or (not field and line.strip()):
            raise ValueError("expected a ## section")
        elif field:
            sections[field].append(line)

    values = {key: "\n".join(body).strip("\n") for key, body in sections.items()}
    if not values or any(not value.strip() for value in values.values()):
        raise ValueError("empty template or section")
    if "tlp" in values:
        values["tlp"] = values["tlp"].strip().lower()
        if values["tlp"] not in TLP_LEVELS:
            raise ValueError("invalid TLP")
    if "\n" in values.get("action_required", ""):
        raise ValueError("Action required must fit on one line")
    if any(token in text.replace("[[title]]", "") for token in ("[[", "]]", "{{", "{%", "{#")):
        raise ValueError("unsupported placeholder")
    return {"name": lines[0][2:].strip(), "fields": values}


def flash_intel_templates():
    """Read on each new form so local additions need no restart."""
    templates = []
    try:
        if DIRECTORY.is_symlink() or DIRECTORY.parent.is_symlink():
            return []
        paths = sorted(DIRECTORY.glob("*.md"))
    except OSError as exc:
        logger.warning("Cannot list flash intel templates: %s", exc)
        return []
    for path in paths:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as file:
                content = file.read(MAX_BYTES + 1)
            if len(content) > MAX_BYTES:
                raise ValueError("file exceeds 64 KiB")
            templates.append(_parse(content.decode("utf-8-sig")))
        except (OSError, ValueError) as exc:
            logger.warning("Skipping flash intel template %s: %s", path.name, exc)
    return templates
