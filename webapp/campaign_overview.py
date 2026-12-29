"""What the sources of a campaign profile add up to: its context elements, which
source contributes what, when the activity was seen, and its indicators.

Everything here works on a campaign as webapp.campaigns reads it and on the
indicator rows of the collection cache, without asking MISP anything, so the
pages, the PDF and the mail show the same figures.
"""

import re
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from analyser.settings import LEVELS
from core.article_extract import _key, technique_id
from core.vuln_lookup import cvss_score
from webapp.pewpew import defang
from webapp.utils import nest_headings

# The kinds of context element, as (kind, label, icon).
KINDS = (("malware", "Malware and tools", "toolbox"), ("technique", "Techniques", "crosshairs"),
         ("actor", "Threat actors", "user-secret"), ("sector", "Sectors", "industry"),
         ("geography", "Geography", "earth-europe"))
KIND_LABELS = {kind: label for kind, label, _icon in KINDS}
TARGET_KINDS = ("sector", "geography")

# The galaxies a source's tags give context from.
_GALAXY_KINDS = {
    **dict.fromkeys(("malpedia", "mitre-malware", "mitre-tool", "mitre-enterprise-attack-malware",
                     "mitre-enterprise-attack-tool", "tool", "malware", "ransomware", "rat", "stealer", "backdoor",
                     "botnet", "banker", "android", "cryptominers", "exploit-kit"), "malware"),
    **dict.fromkeys(("mitre-attack-pattern", "mitre-enterprise-attack-attack-pattern"), "technique"),
    **dict.fromkeys(("threat-actor", "mitre-intrusion-set", "mitre-enterprise-attack-intrusion-set",
                     "microsoft-activity-group"), "actor"),
    "sector": "sector",
    **dict.fromkeys(("country", "target-information", "region"), "geography"),
}
_GALAXY_TAG = re.compile(r'^misp-galaxy:([a-z0-9-]+)="(.+)"$', re.IGNORECASE)
# The id MITRE puts behind a name: "Cobalt Strike - S0154".
_MITRE_ID = re.compile(r"\s+-\s+[SG]\d{4}$")


def without_mitre_id(value: str) -> str:
    return _MITRE_ID.sub("", value).strip()


# The written parts of a profile, as (field, label), in reading order.
PARTS = (("executive_summary", "Executive summary"), ("scope_scale", "Scope and scale"),
         ("primary_threat", "Primary threat to the organisation"), ("current_status", "Current status"),
         ("recommendations", "Top recommendations"), ("targeting", "Target information"))
RELEVANCE = LEVELS

_TYPE_GROUPS = (("IP address", ("ip-src", "ip-dst", "ip-src|port", "ip-dst|port")),
                ("Domain", ("domain", "hostname", "domain|ip", "hostname|port")), ("URL", ("url", "uri")),
                ("File hash", ("md5", "sha1", "sha256", "sha512", "ssdeep", "imphash", "tlsh", "filename|md5",
                               "filename|sha1", "filename|sha256", "filename|sha512")),
                ("E-mail", ("email", "email-src", "email-dst", "email-subject", "email-attachment")),
                ("File name", ("filename",)))
TYPE_GROUP = {type_: label for label, types in _TYPE_GROUPS for type_ in types}

# How many collection sources or publishers the contribution chart names.
_CONTRIBUTORS = 6
# How many indicators the Markdown, and so the mail, lists. The export has all.
_MARKDOWN_INDICATORS = 50


# ── Context ──────────────────────────────────────────────────────────────────

def element_key(kind: str, value: str) -> str:
    """What makes two elements the same one, whatever their case or spacing."""
    technique = technique_id(value) if kind == "technique" else ""
    if technique:
        return f"technique:{technique}"
    bare = without_mitre_id(str(value or ""))
    # A name in another script has no letter a to z to compare by.
    return f"{kind}:{_key(bare) or bare.lower()}"


def element_from_tag(tag: str) -> dict | None:
    """The context element a galaxy tag stands for, or None for any other tag."""
    match = _GALAXY_TAG.match(tag)
    kind = _GALAXY_KINDS.get(match.group(1).lower()) if match else None
    if kind is None:
        return None
    return {"kind": kind, "value": without_mitre_id(match.group(2)), "tag": tag}


def context_from_tags(tags) -> list:
    """The context elements in an event's tags, each once."""
    found = {}
    for tag in tags:
        element = element_from_tag(tag)
        if element:
            found.setdefault(element_key(element["kind"], element["value"]), element)
    return list(found.values())


def _technique_parts(value: str) -> tuple:
    code = technique_id(value)
    return code, re.sub(re.escape(code), "", value, flags=re.IGNORECASE).strip(" -") if code else value


def context(campaign) -> dict:
    """The elements of a campaign by kind, those most sources name first.

    Each has the numbers of the sources that name it, the uuid of its galaxy
    cluster by the number of the source, and ``own``, set when the analyst
    added it to the campaign. One the analyst left out is not here, unless it
    was added by hand afterwards.
    """
    rows = {kind: {} for kind, _label, _icon in KINDS}

    def row(element):
        key = element_key(element["kind"], element["value"])
        code, name = _technique_parts(element["value"]) if element["kind"] == "technique" else ("", element["value"])
        return rows[element["kind"]].setdefault(key, {
            "key": key, "kind": element["kind"], "value": element["value"], "code": code, "name": name,
            "tag": element.get("tag", ""), "sources": [], "own": False, "ai": False, "by": "", "quote": "",
            "read_from": None, "clusters": {}})

    left_out = set(campaign.left_out)
    for source in campaign.sources:
        for element in source.context:
            if element.get("kind") in rows and element_key(element["kind"], element["value"]) not in left_out:
                found = row(element)
                if source.number not in found["sources"]:
                    found["sources"].append(source.number)
                if element.get("uuid"):
                    found["clusters"].setdefault(source.number, element["uuid"])
    for element in campaign.context:
        if element.get("kind") in rows:
            found = row(element)
            found.update(own=True, ai=bool(element.get("ai")), by=element.get("by", ""), quote=element.get("quote", ""),
                         read_from=element.get("source") or None)
            found["tag"] = found["tag"] or element.get("tag", "")
    return {kind: sorted(found.values(), key=lambda e: (-len(e["sources"]), e["code"] or e["name"].lower()))
            for kind, found in rows.items()}


def left_out_elements(campaign) -> list:
    """The elements of the sources the analyst left out, to put back."""
    found = {}
    own = {element_key(e["kind"], e["value"]) for e in campaign.context}
    for source in campaign.sources:
        for element in source.context:
            key = element_key(element["kind"], element["value"])
            if key in campaign.left_out and key not in own:
                found.setdefault(key, {"key": key, "value": element["value"], "kind": element["kind"]})
    return sorted(found.values(), key=lambda e: e["value"].lower())


# ── Indicators and vulnerabilities ───────────────────────────────────────────

def merged_indicators(campaign, rows) -> list:
    """One row per indicator value, with the numbers of its sources.

    A value that is an attribute of one source and in the text of another has
    the attribute's type. to_ids is on when any attribute has it on: reading a
    value in an article never sets it. ``attributes`` has the uuid of the
    attribute by the number of the source.
    """
    numbers = {s.event_uuid: s.number for s in campaign.sources}
    left_out = {v.lower() for v in campaign.left_out_indicators}
    found = {}
    for r in rows:
        number = numbers.get(r["event_uuid"])
        if number is None:
            continue
        row = found.setdefault(r["value"].lower(), {
            "value": r["value"], "type": r["type"], "sources": [], "to_ids": False, "origins": [], "comment": "",
            "attributes": {}, "left_out": r["value"].lower() in left_out})
        if r["origin"] == "attribute" and "attribute" not in row["origins"]:
            row["type"] = r["type"]
        if number not in row["sources"]:
            row["sources"].append(number)
        if r.get("uuid"):
            row["attributes"].setdefault(number, r["uuid"])
        if r["origin"] not in row["origins"]:
            row["origins"].append(r["origin"])
        row["to_ids"] = row["to_ids"] or r["to_ids"]
        row["comment"] = row["comment"] or r["comment"]
    for row in found.values():
        row["sources"].sort()
        row["group"] = TYPE_GROUP.get(row["type"], "Other")
        row["shown"] = defang(row["type"], row["value"])
    return sorted(found.values(), key=lambda r: (-len(r["sources"]), r["group"], r["value"].lower()))


def kept(indicators) -> list:
    return [i for i in indicators if not i["left_out"]]


def indicator_types(indicators) -> list:
    """[(type group, count)], the most common first."""
    return Counter(i["group"] for i in indicators).most_common()


def vulnerabilities(campaign) -> list:
    """The CVEs the sources name, with who names them and what the
    vulnerability database says, the highest score first."""
    found = {}
    for source in campaign.sources:
        for cve in source.cves:
            found.setdefault(cve, []).append(source.number)
    rows = []
    for cve, numbers in found.items():
        details = campaign.cve_details.get(cve) or {}
        rows.append({"cve": cve, "sources": numbers, "score": cvss_score(details.get("cvss")), **{
            key: details.get(key, "") for key in ("title", "severity", "kev", "exploit")}})
    return sorted(rows, key=lambda r: (-(r["score"] or 0), r["cve"]))


# ── Which source contributes what ────────────────────────────────────────────

def contribution(campaign, indicators, by="collection") -> dict:
    """What each collection source, or each publisher, brings to the campaign.

    ``rows`` are the measures as (label, [count per contributor]) and
    ``contributors`` their names, the one that brings most first. "Only from
    here" counts the context elements and indicators no other one has. A chart
    has room for _CONTRIBUTORS; the ones after those count as "Others".
    """
    def name(source):
        return (source.publisher if by == "publisher" else source.source_label) or source.source_label or "Unknown"

    by_number = {s.number: name(s) for s in campaign.sources}
    found = _contribution(campaign, indicators, by_number)
    if len(found["contributors"]) > _CONTRIBUTORS:
        first = found["contributors"][:_CONTRIBUTORS - 1]
        found = _contribution(campaign, indicators,
                              {n: label if label in first else "Others" for n, label in by_number.items()})
    return found


def _contribution(campaign, indicators, by_number) -> dict:
    stories = Counter(by_number.values())
    elements, values, only = Counter(), Counter(), Counter()
    shared = 0
    for tally, sources in ([(elements, e["sources"]) for group in context(campaign).values() for e in group]
                           + [(values, i["sources"]) for i in kept(indicators)]):
        names = {by_number[n] for n in sources if n in by_number}
        tally.update(names)
        if len(names) == 1:
            only.update(names)
        elif names:
            shared += 1
    contributors = sorted(stories, key=lambda n: (n == "Others", -(elements[n] + values[n]), -stories[n], n.lower()))
    rows = [(label, [tally[n] for n in contributors]) for label, tally in (
        ("Sources", stories), ("Context elements", elements), ("Indicators", values), ("Only from here", only))]
    return {"contributors": contributors, "rows": rows, "shared": shared}


# ── When it happened ─────────────────────────────────────────────────────────

def _next_month(day: date) -> date:
    return (day.replace(day=28) + timedelta(days=4)).replace(day=1)


def parse_day(value, end=False) -> date | None:
    """A day from YYYY-MM-DD, or the first or last day of a YYYY-MM."""
    value = str(value or "").strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}", value):
            first = date.fromisoformat(value + "-01")
            return _next_month(first) - timedelta(days=1) if end else first
        # fromisoformat takes 20261005 and 2026-W41-1 too.
        return date.fromisoformat(value) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else None
    except (ValueError, OverflowError):
        return None


def _periods(campaign) -> list:
    """Every period of observed activity, as (first day, last day)."""
    pairs = [(m.get("start"), m.get("end") or m.get("start")) for m in campaign.moments]
    pairs += [(first, last) for s in campaign.sources for first, last in s.observed]
    periods = [(parse_day(first), parse_day(last, end=True)) for first, last in pairs]
    return sorted((a, b) if a <= b else (b, a) for a, b in periods if a and b)


def _buckets(first: date, last: date) -> tuple:
    """The weeks from first to last, or the months when a chart of the weeks
    would be too wide to read, as [(first day, last day)] and which of the two.
    The last ten years of them, as an empty timestamp in MISP reads as 1970."""
    first = max(first, last - timedelta(days=3650))
    monthly = (last - first).days > 7 * 60
    start = first.replace(day=1) if monthly else first - timedelta(days=first.weekday())
    found = []
    while start <= last:
        after = _next_month(start) if monthly else start + timedelta(days=7)
        found.append((start, after - timedelta(days=1)))
        start = after
    return found, "month" if monthly else "week"


def _label(chart, unit) -> None:
    """Name the first week of each month, or only each January when the chart
    is of months: there is no room for all their names."""
    before = None
    for bar in chart:
        month = bar["start"].month
        if unit == "month":
            bar["label"] = str(bar["start"].year) if month == 1 else ""
        elif month != before:
            bar["label"] = bar["start"].strftime("%b %Y" if month == 1 or before is None else "%b")
        else:
            bar["label"] = ""
        before = month


def activity(campaign) -> dict:
    """When the activity was observed and when it was reported on.

    Observed comes from the first and last seen dates of MISP attributes and
    from the moments the analyst has on the campaign; reported from the day a
    source was published. A source whose publication day is not known counts on
    the day of its event, and ``undated`` says how many do: for an article that
    is the day it was collected.
    """
    periods = _periods(campaign)
    undated = [s for s in campaign.sources if not parse_day(s.published_date)]
    reported = sorted(filter(None, (parse_day(s.published_date) or parse_day(s.event_date) for s in campaign.sources)))
    first = min((p[0] for p in periods), default=None)
    latest = max((p[1] for p in periods), default=None)
    # A month given as the latest activity runs to its last day, which may be
    # still to come.
    latest = min(latest, date.today()) if latest else None
    chart, unit, peak = [], "week", None
    days = [d for d in (first, latest, *reported) if d]
    if days:
        spans, unit = _buckets(min(days), max(days))
        for a, b in spans:
            chart.append({"start": a, "end": b, "observed": sum(p[0] <= b and p[1] >= a for p in periods),
                          "reported": sum(a <= d <= b for d in reported)})
        _label(chart, unit)
        peak = max(chart, key=lambda b: (b["observed"], b["reported"]))
    return {"first": first, "latest": latest, "reported_first": reported[0] if reported else None,
            "reported_last": reported[-1] if reported else None, "chart": chart, "unit": unit, "peak": peak,
            "undated": len(undated), "top": max((b["observed"] + b["reported"] for b in chart), default=0)}


# ── The profile as Markdown ──────────────────────────────────────────────────

def _cites(numbers) -> str:
    return "".join(f"[{n}]" for n in numbers)


def render_markdown(campaign, indicators, preview_url="") -> str:
    """The profile as Markdown, for its report in MISP and the mail and chat
    channels. What the analyst added is marked so, and the notes and the parts
    left empty are not in it. Indicators are defanged."""
    when = activity(campaign)
    observed = f"{when['first']} to {when['latest']}" if when["first"] else ""
    reported = f"{when['reported_first']} to {when['reported_last']}" if when["reported_first"] else ""
    meta = [("ID", campaign.cp_id), ("Date", datetime.now(timezone.utc).strftime("%Y-%m-%d")),
            ("Classification", f"TLP:{campaign.tlp.upper()}"), ("Author", campaign.author),
            ("Audience", campaign.audience), ("Campaign status", campaign.status),
            ("Update", str(campaign.update_number or "")),
            ("Observed", observed), ("Reported", reported),
            ("Attributed to", campaign.attributed_to)]
    lines = [f"# {campaign.title or campaign.cp_id}", ""]
    lines += [f"**{label}:** {value}" for label, value in meta if value]
    lines += ["", "---", ""]
    for field, label in PARTS:
        if getattr(campaign, field):
            lines += [f"## {label}", "", nest_headings(getattr(campaign, field)), ""]

    groups = context(campaign)
    if any(groups.values()):
        lines += ["## Context", ""]
        for kind, label, _icon in KINDS:
            if groups[kind]:
                names = [f"{(e['code'] + ' ' + e['name']).strip()} "
                         f"{_cites(e['sources']) or '(added by the analyst)'}" for e in groups[kind]]
                lines.append(f"- **{label}:** {', '.join(names)}")
        lines += ["", "The numbers are those of the sources below.", ""]
    if campaign.moments:
        lines += ["## Timeline", ""]
        for m in campaign.moments:
            lines.append(f"- **{m['start']}{' to ' + m['end'] if m.get('end') else ''}:** {m['text']}")
        lines.append("")
    cves = vulnerabilities(campaign)
    if cves:
        lines += ["## Vulnerabilities", ""]
        for v in cves:
            facts = [f for f in (v["title"], f"CVSS {v['score']}" if v["score"] else "",
                                 "known exploited" if v["kev"] else "") if f]
            lines.append(f"- **{v['cve']}**{': ' + ', '.join(facts) if facts else ''} {_cites(v['sources'])}")
        lines.append("")
    chosen = kept(indicators)
    if chosen:
        count = f"{len(chosen)} indicator{'s' if len(chosen) != 1 else ''}"
        if len(chosen) > _MARKDOWN_INDICATORS:
            count += f", of which the {_MARKDOWN_INDICATORS} most sources name"
        lines += ["## Indicators", "", count + ":", "", "| Indicator | Type | Sources |", "| --- | --- | --- |"]
        lines += ["| `" + i["shown"].replace("|", "\\|").replace("`", "'") + f"` | {i['type'].replace('|', ' / ')} "
                  f"| {_cites(i['sources'])} |" for i in chosen[:_MARKDOWN_INDICATORS]]
        lines.append("")
    if campaign.sources:
        lines += ["## Sources", ""]
        for s in campaign.sources:
            facts = [f for f in (s.publisher or s.source_label, s.published_date or s.event_date,
                                 f"TLP:{s.tlp.upper()}",
                                 f"{s.relevance.replace('-', ' ')} relevance" if s.relevance else "") if f]
            address = f" <{s.url}>" if s.url else ""
            lines.append(f"- [{s.number}] {s.title or 'Untitled'} ({', '.join(facts)}){address}")
        lines.append("")
    if preview_url:
        lines += [f"[Open campaign profile]({preview_url})", ""]
    return "\n".join(lines)
