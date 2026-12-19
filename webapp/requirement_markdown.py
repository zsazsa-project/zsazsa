"""PIRs and GIRs as Markdown: the export of the pages and the API, and the
reading of it back for an import.

The export has a heading per requirement and a labelled line or list per field.
The reader is looser than that, as people and models write these by hand: a
label may be bold, plain, a bullet or a heading of its own, go by another name,
or be left out for the question or topic, and a list may be on one line or in
bullets. What it cannot place comes back as a note rather than being dropped in
silence. Whether a sector or a stakeholder exists is for the caller to check.
"""

import re
from datetime import date, datetime, timezone

from webapp.utils import dedup_lower

_TITLES = {"pir": "Priority Intelligence Requirements", "gir": "General Intelligence Requirements"}
MAIN_FIELD = {"pir": "question", "gir": "topic"}
_BACKGROUND_FIELD = {"pir": "context", "gir": "description"}

# The scope lists in the order of the export and the notification, with their
# label there and the category of their scope items.
SCOPE = (
    ("geographic_scope", "Geography", "Geography"),
    ("sectors", "Sectors", "Sector"),
    ("threat_actors", "Threat actors", "Threat Actor"),
    ("threat_types", "Threat types", "Threat Type"),
    ("technology", "Technology", "Technology"),
    ("vendor", "Vendor", "Vendor"),
    ("incident", "Incident", "Incident"),
    ("campaign", "Campaign", "Campaign"),
    ("mitre_attack_techniques", "ATT&CK techniques", None),
)


# ── Writing ───────────────────────────────────────────────────────────────────

def _entry(value) -> str:
    """An entry of a list on one line, in quotes when it would read as two."""
    return '"' + value.replace('"', '""') + '"' if re.search('[,;"]', value) else value


def _joined(values) -> str:
    return ", ".join(_entry(v) for v in values)


def _names(uuids, stakeholders) -> list:
    """Who a distribution names: stakeholders are stored by UUID, and by name in older records."""
    by_uuid = {s.uuid: s.name for s in stakeholders}
    return list(dict.fromkeys(by_uuid.get(value, value) for value in uuids or [] if value))


def _scope_lines(req) -> list:
    lines = []
    for field, label, category in SCOPE:
        # An older record can have a scope item that is not in the scope list.
        values = dedup_lower([*(getattr(req, field, None) or []),
                              *(fp.value for fp in req.focus_points if fp.category == category)])
        if values:
            lines.append(f"- {label}: {_joined(values)}")
    if getattr(req, "time_frame", ""):
        lines.append(f"- Time frame: {req.time_frame}")
    if req.out_of_scope:
        lines.append(f"- Out of scope: {_joined(req.out_of_scope)}")
    return lines


def _sub_question(question) -> str:
    details = [f"{word} {question[key]}" for word, key in (("assigned to", "assigned_to"), ("due", "due_date"))
               if question.get(key)]
    return f"- {question['text']}" + (f" ({', '.join(details)})" if details else "")


def _section(title, lines) -> list:
    return ["", f"**{title}:**", *lines] if lines else []


def _requirement_lines(kind, req, stakeholders, girs) -> list:
    levels = [f"**Intelligence level:** {_joined(req.intel_level)}"] if req.intel_level else []
    owner_and_review = [f"**Owner:** {req.owner_display or '-'}",
                        f"**Next review:** {req.next_review.isoformat() if req.next_review else '-'}"]
    if kind == "pir":
        lines = [f"## {req.pir_id}", "", f"**Question:** {req.question}", ""]
        if req.context:
            lines += [f"**Context:** {req.context}", ""]
        lines += [*levels, f"**Priority:** {req.priority}", f"**Status:** {req.status}",
                  f"**Time sensitivity:** {req.time_sensitivity or '-'}", *owner_and_review]
        decision = [("Decision", req.decision_supported), ("Decision maker", _joined(req.decision_maker)),
                    ("Consequence if unanswered", _joined(req.consequence)), ("Deadline", req.deadline)]
    else:
        lines = [f"## {req.gir_id}: {req.topic}", ""]
        if req.description:
            lines += [req.description, ""]
        lines += [*levels, f"**Status:** {req.status}", f"**Review cycle:** {req.review_cycle or '-'}",
                  *owner_and_review]
        decision = [("Deadline", req.deadline)]
    if req.priority_justification:
        lines += ["", f"**Priority justification:** {req.priority_justification}"]
    lines += _section("Scope", _scope_lines(req))
    lines += _section("Decision support", [f"- {label}: {value}" for label, value in decision if value])
    lines += _section("Sub-questions", [_sub_question(q) for q in req.sub_questions])
    linked = getattr(req, "linked_gir_uuids", None) or []
    lines += _section("Related GIRs", [f"- {g.gir_id}: {g.topic}" for g in girs if g.uuid in linked])
    if req.collection_sources:
        lines += ["", f"**Collection sources:** {_joined(req.collection_sources)}"]
    deliverable = [("Format", req.output_format), ("Distribution", _names(req.distribution, stakeholders))]
    lines += _section("Deliverable", [f"- {label}: {_joined(values)}" for label, values in deliverable if values])
    if getattr(req, "resolution_note", ""):
        lines += ["", f"**Resolution:** {req.resolution_note}"]
    return [*lines, "", "---", ""]


def export(kind, reqs, stakeholders, girs=()) -> str:
    """The requirements as one Markdown document. ``girs`` are those a PIR can be linked to."""
    lines = [f"# {_TITLES[kind]}", f"Exported: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", ""]
    for req in reqs:
        lines += _requirement_lines(kind, req, stakeholders, girs)
    return "\n".join(lines)


# ── Reading ───────────────────────────────────────────────────────────────────

# How a field is read: "text" goes on until the next label, "line" is one line,
# and "list" and "questions" are a line or the bullets under the label.
_READ_AS = {
    "question": "text", "context": "text", "topic": "text", "description": "text",
    "priority_justification": "text", "decision_supported": "text", "resolution_note": "text",
    "sub_questions": "questions", "linked_gir_uuids": "list",
    **{field: "line" for field in ("priority", "time_sensitivity", "time_frame", "review_cycle", "owner", "deadline",
                                   "next_review", "status")},
    **{field: "list" for field in ("intel_level", "decision_maker", "consequence", "out_of_scope",
                                   "collection_sources", "output_format", "distribution",
                                   *(field for field, _, _ in SCOPE))},
}
# Text that is one line in the forms, so a line break in it is only a wrapped line.
_ONE_LINE = {"topic", "decision_supported"}
_LABELS = {
    "question": "question, intelligence question", "context": "context, background", "topic": "topic, title",
    "description": "description, details", "intel_level": "intelligence level, intel level, level",
    "priority": "priority", "time_sensitivity": "time sensitivity, urgency", "status": "status",
    "review_cycle": "review cycle, review", "owner": "owner", "next_review": "next review, next review date",
    "geographic_scope": "geography, geographic scope, countries, country, region, location",
    "sectors": "sector, industry, industries", "threat_actors": "threat actor, actor",
    "threat_types": "threat type, threat", "technology": "technology, technologies, system",
    "vendor": "vendor, supplier", "incident": "incident", "campaign": "campaign",
    "mitre_attack_techniques": "ATT&CK technique, MITRE ATT&CK technique, MITRE ATT&CK, technique, TTP",
    "time_frame": "time frame, timeframe, period", "out_of_scope": "out of scope, exclusion, exclude, excluded",
    "decision_supported": "decision, decision supported", "decision_maker": "decision maker",
    "consequence": "consequence if unanswered, consequence", "deadline": "deadline, deadline for decision",
    "priority_justification": "priority justification, justification, rationale",
    "sub_questions": "sub-question, subquestion", "linked_gir_uuids": "related GIR, linked GIR",
    "collection_sources": "collection source, source",
    "output_format": "format, output format, output product format, output product, deliverable format, "
                     "deliverable, report via, updates via, delivered as",
    "distribution": "distribution, recipient, audience, stakeholder", "resolution_note": "resolution, resolution note",
}
_PIR_ONLY = {"question", "context", "priority", "time_sensitivity", "time_frame", "decision_supported",
             "decision_maker", "consequence", "linked_gir_uuids", "resolution_note"}
_GIR_ONLY = {"topic", "description", "review_cycle"}
# Headings of the export that have no value of their own.
_SECTIONS = ("scope", "decision support", "focus points", "exported")

# What is read can be long and is written by others, so none of these may go over
# the same spaces again and again.
_HEADING = re.compile(r"(#{1,6})\s+(.*)$")
_RECORD_HEADING = re.compile(r"(PIR|GIR)(?:[-_ ]?\d+)?\s*(?:[:.]\s*(.*)|-\s+(.*))?$", re.IGNORECASE)
# "**Label:** value", "**Label**: value" and "Label: value".
_LABELLED = [re.compile(pattern) for pattern in (r"\*\*([^:*]{1,60}):\*\*\s*(.*)$", r"\*\*([^:*]{1,60})\*\*\s*:\s*(.*)$",
                                                 r"([^:*]{1,60}):(?:\s+(.*))?$")]
_BULLET = re.compile(r"(?:[-*+]|\d+[.)])\s+(.*)$")
_RULE = re.compile(r"[-*_]{3,}$")
# "[Vendor] Siemens", from the exports of before. "[Vendor](https://...)" is a link.
_FOCUS_POINT = re.compile(r"\[([^\]]+)\]\s+(.+)$")
_LISTED = re.compile(r'\s*(?:"((?:[^"]|"")*)"|([^,;]+))\s*(?:[,;]|$)')
_QUESTION_DETAILS = re.compile(r"\((?:assigned to ([^()]+?))?(?:,? ?due (\d{4}-\d{2}-\d{2}))?\)$", re.IGNORECASE)
_NOTHING = {"-", "none", "n/a"}


def _words(text) -> str:
    """A label in the form they are compared in, so its case, plural and punctuation do not matter."""
    return " ".join(word.rstrip("s") for word in re.findall(r"[a-z]+", text.lower()))


_FIELD_OF_LABEL = {_words(label): field for field, labels in _LABELS.items() for label in labels.split(", ")}
_FIELD_OF_CATEGORY = {_words(category): field for field, _, category in SCOPE if category}
_SECTION_WORDS = {_words(s) for s in _SECTIONS}
_TITLE_WORDS = {_words(t) for t in (*_TITLES.values(), "PIRs", "GIRs", "intelligence requirements")}


def split_list(text) -> list:
    """The entries of a list on one line, separated by commas or semicolons, an entry in quotes kept whole."""
    entries = [(m[1].replace('""', '"') if m[1] is not None else m[2]).strip() for m in _LISTED.finditer(text)]
    return [entry for entry in entries if entry and entry.lower() not in _NOTHING]


def read_date(text) -> str:
    """The date as YYYY-MM-DD, or "" when it is not one."""
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError:
        return ""


def pick(text, choices) -> str:
    """The one of ``choices`` that ``text`` means, or "": a few of its words are
    enough, as long as they fit one choice only. "flash alerts" is a Flash intel
    alert."""
    given = set(_words(text).split())
    for choice in choices:
        if set(_words(choice).split()) == given:
            return choice
    found = [c for c in choices if given and (given <= set(_words(c).split()) or set(_words(c).split()) <= given)]
    return found[0] if len(found) == 1 else ""


class _Record:
    """One requirement while it is read."""

    def __init__(self, kind, level=0, title=""):
        self.kind, self.level, self.title = kind, level, title
        self.fields, self.notes = {}, []
        # The field the next lines belong to.
        self.open = _BACKGROUND_FIELD[kind] if title else None
        self.main_unlabelled = False

    def label(self, field, value, bullet=False):
        """A label was read, with what follows it on the line."""
        self.open = None
        if value.strip().lower() in _NOTHING:
            return
        if value:
            self.add(field, value)
        # A line or a list that is complete takes nothing more.
        if not value or (_READ_AS[field] == "text" and not bullet):
            self.open = field

    def add(self, field, value, entry=False):
        """Add to a field. ``entry`` when the value is one bullet of a list."""
        read_as = _READ_AS[field]
        if read_as == "text":
            self.fields.setdefault(field, []).append(value)
        elif read_as == "line":
            self.fields[field] = value
            self.open = None
        elif read_as == "questions":
            self.fields.setdefault(field, []).append(_read_question(value))
        else:
            whole = entry and not value.startswith('"')
            self.fields.setdefault(field, []).extend([value] if whole else split_list(value))

    def unlabelled(self, line, bullet):
        """A line that has no label: more of the open field, the question or
        topic itself, or what is said after it."""
        if self.open and _READ_AS[self.open] == "text":
            self.add(self.open, line)
        elif self.open and (bullet or self.open not in self.fields):
            self.add(self.open, bullet or line, entry=bool(bullet))
        elif not self.fields and not self.title and _words(_labelled(bullet or line)[0]) not in _FIELD_OF_LABEL:
            self.open, self.main_unlabelled = MAIN_FIELD[self.kind], True
            self.add(self.open, bullet or line)
        else:
            self.notes.append(f"Not read: {line.strip()[:200]}")

    def blank(self):
        if not self.open or _READ_AS[self.open] != "text":
            return
        # A first paragraph without a label is the question, the next one its background.
        if self.open == MAIN_FIELD[self.kind] and self.main_unlabelled:
            self.open = _BACKGROUND_FIELD[self.kind]
        elif self.open in self.fields:
            self.fields[self.open].append("")

    def result(self):
        main = MAIN_FIELD[self.kind]
        fields = {name: "\n".join(value).strip() if _READ_AS[name] == "text" else value
                  for name, value in self.fields.items()}
        if main not in fields and self.title:
            fields[main] = self.title
        elif self.title and self.title != fields[main]:
            self.notes.append(f"Not read: {self.title[:200]}")
        for name in _ONE_LINE & fields.keys():
            fields[name] = " ".join(fields[name].split())
        return {name: value for name, value in fields.items() if value}, self.notes


def _read_question(text) -> dict:
    details = _QUESTION_DETAILS.search(text)
    if not details or not any(details.groups()) or (details[2] and not read_date(details[2])):
        return {"text": text, "assigned_to": "", "due_date": ""}
    return {"text": text[:details.start()].rstrip(), "assigned_to": details[1] or "", "due_date": details[2] or ""}


def _field_of(kind, label):
    field = _FIELD_OF_LABEL.get(_words(label))
    return None if field in (_GIR_ONLY if kind == "pir" else _PIR_ONLY) else field


def _labelled(text) -> tuple:
    """The label of a line and what follows it, ("", "") for a line without one."""
    for pattern in _LABELLED:
        match = pattern.match(text)
        if match:
            return match[1], match[2] or ""
    return "", ""


def _start(records, kind, level, title):
    """Start a requirement at a heading. What was started for the title of the
    document, above the headings of the requirements, is none."""
    last = records[-1]
    if not last.fields and (not last.title or last.level < level):
        records.pop()
    records.append(_Record(kind, level, title))


def parse(kind, text) -> list:
    """The requirements in a Markdown text, each as (fields, notes).

    The fields are named as in the API and hold what the text says, unchecked:
    ``owner``, ``distribution`` and ``linked_gir_uuids`` have names, and
    ``status`` is there so the caller can say it is not used. Raises ValueError
    for a text with a requirement of the other kind.
    """
    records = [_Record(kind)]
    for raw in text.splitlines():
        line, record = raw.strip(), records[-1]
        if not line:
            record.blank()
            continue
        if line.startswith("```"):
            continue
        if _RULE.match(line):
            record.open = None
            continue
        heading = _HEADING.match(line)
        if heading:
            level, title = len(heading[1]), heading[2].rstrip("#").strip("* ")
            named = _RECORD_HEADING.match(title)
            if named:
                if named[1].lower() != kind:
                    raise ValueError(f"there is a {named[1].upper()} in it, not a {kind.upper()}: {title[:100]}")
                _start(records, kind, level, (named[2] or named[3] or "").strip())
                continue
            if _words(title) in _TITLE_WORDS:
                continue
            label = _labelled(title)[0] or title
            if _field_of(kind, label) or _words(label) in _SECTION_WORDS:
                # "### Scope" is read as "Scope:".
                line = title if ":" in title else f"{title}:"
            elif level <= record.level or not record.level or not record.fields:
                _start(records, kind, level, title)
                continue
            else:
                line = title
        bullet = _BULLET.match(line)
        content = bullet[1] if bullet else line
        focus_point = _FOCUS_POINT.match(content)
        scope_field = _FIELD_OF_CATEGORY.get(_words(focus_point[1])) if focus_point else None
        if scope_field:
            record.add(scope_field, focus_point[2], entry=True)
            continue
        label, value = _labelled(content)
        if label and _words(label) in _SECTION_WORDS:
            record.open = None
            continue
        field = _field_of(kind, label) if label else None
        if field is None:
            record.unlabelled(raw.rstrip() if not heading else line, bullet[1] if bullet else "")
            continue
        if field == MAIN_FIELD[kind] and field in record.fields:
            record = _Record(kind, record.level)
            records.append(record)
        record.label(field, value, bool(bullet))
    return [record.result() for record in records if record.fields or record.title]
