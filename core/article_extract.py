"""Reading a scraped article into the parts of a MISP event, before any of it
is written to MISP.

The article is cut into numbered blocks, the page around it (the site's header,
the share bar, "Top Stories" and the like) is marked as furniture, and the
indicators core.indicators finds are numbered as candidates. The model reads
the article's own blocks and answers in the four vertices of the Diamond Model
(adversary, capability, infrastructure, victim), each value with the block
that states it. check() keeps what holds against the article and the MISP
galaxies, says for each item what it becomes in MISP, and lists what it did
not keep and why, so the analyst can put it back.

Nothing here talks to MISP, Flask or the model, so the analyser can use it as
the web app does and the tests run it offline. webapp.article_events turns the
result into a MISP event.
"""

import json
import os
import re

import pymisp

from core import indicators
from core.vuln_lookup import CVE_RE

SCHEMA_VERSION = 1
VERTICES = ("adversary", "capability", "infrastructure", "victim")
VERTEX_LABELS = {"adversary": "Adversary", "capability": "Capability", "infrastructure": "Infrastructure",
                 "victim": "Victim"}
ASSERTIONS = ("observed", "reported", "suspected", "historical", "referenced", "negated")
KINDS = {
    "adversary": ("actor", "group", "campaign", "operation", "service"),
    "capability": ("malware", "tool", "technique", "exploit", "filename"),
    "infrastructure": ("service", "protocol", "host", "channel"),
    "victim": ("sector", "country", "region", "organisation", "technology"),
}
# What an indicator does in the activity. "reference", "page" and "benign" are
# not part of it.
ROLES = ("c2", "delivery", "lure", "payload", "exfiltration", "exploited", "reference", "page", "benign")

# The model reads at most this much of the article, a long report included.
_MAX_CHARS = 40_000
_QUOTE_CHARS = 320

_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*)$")
_LIST_ITEM = re.compile(r"^\s*(?:[*+-]|\d{1,3}[.)])\s+(.*)$")
_EMPHASIS = re.compile(r"\*\*|__")
# The icons of a site's icon font, which a scraped page keeps as characters of
# Unicode's private use area, between the asterisks of its bold markers.
_ICONS = re.compile("[\ue000-\uf8ff]")
# A short block that opens the page around the article once the article is
# over: the share bar, the tag list, the site's other stories.
_TRAILER = re.compile(
    r"^\W*(?:found this article interesting|share\b|tweet\b|top stories|related (?:articles|posts|stories|news)|"
    r"you (?:may|might) also like|recommended\b|subscribe\b|sign up\b|get the latest|leave a (?:comment|reply)|"
    r"about the author|tags?\s*:|filed under|more (?:from|stories|news)\b|popular (?:posts|stories)|trending\b|"
    r"latest news|featured resources|weekly recap)", re.IGNORECASE)
_TRAILER_MAX = 160
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# What a malware or tool name ends with in one source and not in another:
# "Satacom downloader", "BabaDeda Loader" and the galaxy's "Babadeda".
_GENERIC_SUFFIX = re.compile(r"(?:downloader|loader|dropper|stealer|infostealer|rat|backdoor|malware|ransomware|"
                             r"trojan|botnet|implant|family)$")

# The attribute an indicator becomes, by the kind core.indicators gives it.
ATTRIBUTE_TYPES = {"domain": ("domain", "Network activity"), "ip": ("ip-dst", "Network activity"),
                   "url": ("url", "Network activity"), "md5": ("md5", "Payload delivery"),
                   "sha1": ("sha1", "Payload delivery"), "sha256": ("sha256", "Payload delivery"),
                   "sha512": ("sha512", "Payload delivery")}


def _relationship_names() -> set:
    path = os.path.join(os.path.dirname(pymisp.__file__), "data", "misp-objects", "relationships",
                        "definition.json")
    with open(path) as fh:
        return {v["name"] for v in json.load(fh)["values"]}


RELATIONSHIPS = _relationship_names()


def _text(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _key(value) -> str:
    """A name as it is compared: lower case, letters and digits only."""
    return re.sub(r"[^0-9a-z]+", "", str(value or "").lower())


def _bare_key(value) -> str:
    """The key without a generic word at its end, such as "loader"."""
    key = _key(value)
    bare = _GENERIC_SUFFIX.sub("", key)
    return bare if len(bare) >= 3 else key


# ── The article ──────────────────────────────────────────────────────────────

def cut(text: str) -> list:
    """The article as numbered blocks: a heading, a paragraph or a list item
    each, without the Markdown emphasis, and without blocks that have no
    letter or digit, such as a row of bold markers."""
    blocks, lines = [], []

    def add(kind, raw, level=0):
        clean = " ".join(_EMPHASIS.sub("", _ICONS.sub("", raw)).split())
        if re.search(r"\w", clean):
            blocks.append({"id": len(blocks) + 1, "kind": kind, "level": level, "text": clean,
                           "furniture": False})

    def flush():
        if lines:
            add("p", " ".join(lines))
            lines.clear()

    for line in (text or "").splitlines():
        if not line.strip():
            flush()
        elif heading := _HEADING.match(line):
            flush()
            add("h", heading.group(2), len(heading.group(1)))
        elif item := _LIST_ITEM.match(line):
            flush()
            add("li", item.group(1))
        else:
            lines.append(line.strip())
    flush()
    return blocks


def mark_furniture(blocks: list, title: str = "") -> tuple:
    """Mark the page around the article, and return the article's first block
    and the block after its last, as indexes.

    The article starts at the heading with its title, or the first top
    heading, when one is in the first half of the page: what comes before is
    the site's header. It ends at the first short block that opens the share
    bar, the tag list or the site's other stories. A page where this would
    leave almost nothing is taken as all article.
    """
    start, end = 0, len(blocks)
    half = blocks[:max(1, len(blocks) // 2)]
    want = _key(title)
    titled = [i for i, b in enumerate(half) if b["kind"] == "h" and want and _key(b["text"])
              and (_key(b["text"]).startswith(want) or want.startswith(_key(b["text"])))]
    top = [i for i, b in enumerate(half) if b["kind"] == "h" and b["level"] == 1]
    if titled or top:
        start = (titled or top)[0]
    for i in range(start + 1, len(blocks)):
        text = blocks[i]["text"]
        if len(text) <= _TRAILER_MAX and _TRAILER.match(text):
            end = i
            break
    if end - start < 2:
        start, end = 0, len(blocks)
    for i, b in enumerate(blocks):
        b["furniture"] = not start <= i < end
    return start, end


def candidates(blocks: list) -> list:
    """The indicators the page marks, numbered, each once, with the blocks it is
    in and how the article writes it. One that is only in the page furniture
    is marked so: it is not part of the article."""
    found = {}
    for b in blocks:
        for kind, start, end, value in indicators.find(b["text"]):
            c = found.setdefault(value, {"n": len(found) + 1, "kind": kind, "value": value,
                                         "written": b["text"][start:end], "blocks": []})
            if b["id"] not in c["blocks"]:
                c["blocks"].append(b["id"])
    by_id = {b["id"]: b for b in blocks}
    for c in found.values():
        c["furniture"] = all(by_id[n]["furniture"] for n in c["blocks"])
    return list(found.values())


def model_text(meta: dict, blocks: list, cands: list) -> str:
    """What the model reads: where the article is from, its own blocks with
    their numbers, and the indicators found in them."""
    lines = [f"Title: {meta.get('title', '')}", f"Source: {meta.get('source', '')}",
             f"Date: {meta.get('date', '')}", "", "Blocks:"]
    size = 0
    for b in blocks:
        if b["furniture"]:
            continue
        line = f"[{b['id']}] {'# ' if b['kind'] == 'h' else '- ' if b['kind'] == 'li' else ''}{b['text']}"
        size += len(line)
        if size > _MAX_CHARS:
            lines.append("(The rest of the article is left out.)")
            break
        lines.append(line)
    article = [c for c in cands if not c["furniture"]]
    lines += ["", "Indicators found in the article, by number:"]
    lines += [f"[{c['n']}] {c['kind']} {c['value']} (block {', '.join(map(str, c['blocks']))})" for c in article]
    if not article:
        lines.append("(none)")
    return "\n".join(lines)


def article_blocks(blocks: list) -> int:
    return sum(1 for b in blocks if not b["furniture"])


# ── What the model's answer holds ────────────────────────────────────────────

def galaxy_index(tags: dict) -> dict:
    """Galaxy clusters by the key their name is compared with, as (value,
    tag): by the whole name, and by the name without a generic word at its
    end when only one cluster has that. ``tags`` maps a cluster's value to
    its tag, as misp_store._galaxy_tag_map gives it."""
    exact, bare, clash = {}, {}, set()
    for value, tag in tags.items():
        exact.setdefault(_key(value), (value.strip(), tag))
        b = _bare_key(value)
        if b in bare and bare[b][1] != tag:
            clash.add(b)
        bare.setdefault(b, (value.strip(), tag))
    for b in clash:
        bare.pop(b, None)
    return {"exact": exact, "bare": bare}


def _find(index: dict, names) -> tuple | None:
    for name in names:
        if hit := index.get("exact", {}).get(_key(name)):
            return hit
    for name in names:
        if hit := index.get("bare", {}).get(_bare_key(name)):
            return hit
    return None


def technique_id(value) -> str:
    match = _TECHNIQUE.search(str(value or "").upper())
    return match.group(0) if match else ""


def _int(value):
    # isdigit() also takes "²", which int() refuses.
    if isinstance(value, str) and value.strip().isdecimal():
        value = int(value)
    return value if type(value) is int else None


def _activities(answer: dict) -> list:
    acts, seen = [], set()
    for raw in answer.get("activities") if isinstance(answer.get("activities"), list) else []:
        if not isinstance(raw, dict):
            continue
        aid = _text(raw.get("id"), 8).lower()
        name = _text(raw.get("name"), 160)
        if re.fullmatch(r"a\d{1,3}", aid) and name and aid not in seen:
            acts.append({"id": aid, "name": name, "main": bool(raw.get("main"))})
            seen.add(aid)
    if not acts:
        acts = [{"id": "a1", "name": _text(answer.get("title"), 160) or "The activity", "main": True}]
    if not any(a["main"] for a in acts):
        acts[0]["main"] = True
    main = next(a for a in acts if a["main"])
    for a in acts:
        a["main"] = a is main
    return acts


def _proposal(vertex: str, raw, cands: dict, acts: dict, main: str) -> dict | None:
    """One value of the model's answer as zsazsa reads it, before it is checked."""
    if not isinstance(raw, dict):
        return None
    cand = cands.get(_int(raw.get("candidate")))
    value = cand["value"] if cand else _text(raw.get("value"), 200)
    if not value:
        return None
    kind = cand["kind"] if cand else _text(raw.get("kind"), 20).lower()
    role = _text(raw.get("role"), 20).lower()
    assertion = _text(raw.get("assertion"), 20).lower()
    activity = _text(raw.get("activity"), 8).lower()
    aliases = raw.get("aliases") if isinstance(raw.get("aliases"), list) else []
    return {"vertex": vertex, "kind": kind, "value": value, "candidate": cand["n"] if cand else None,
            "role": role if role in ROLES else "", "assertion": assertion if assertion in ASSERTIONS else "reported",
            "activity": activity if activity in acts else main,
            "block": _int(raw.get("block")),
            "aliases": [a for a in (_text(x, 120) for x in aliases[:8]) if a]}


def _written_in(value: str, text: str) -> bool:
    return bool(_key(value)) and _key(value) in _key(text)


def _shorten(text: str, limit: int = 160) -> str:
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _failure(p: dict, blocks: dict, cands: dict) -> str:
    """Why a value does not hold against the article, or "" when it does. The
    block of an indicator is moved to one of the article's when the model
    named another."""
    if p["assertion"] == "negated":
        return "the article says it is not the case"
    if p["assertion"] == "referenced":
        return "the article only mentions it"
    if p["role"] == "page":
        return "the model read it as part of the page, not of the activity"
    if p["role"] == "benign":
        return "the model read it as not malicious"
    cand = cands.get(p["candidate"])
    if cand is not None:
        if cand["furniture"]:
            first = blocks[cand["blocks"][0]]
            return f"only in the page furniture, block {first['id']}: \"{_shorten(first['text'])}\""
        own = [n for n in cand["blocks"] if not blocks[n]["furniture"]]
        if p["block"] not in own:
            p["block"] = own[0]
        return ""
    block = blocks.get(p["block"])
    if p["kind"] == "technique" or p["vertex"] == "victim":
        # Not written as such: the model reads a technique or a sector from
        # what the block says, so the block it names is the evidence.
        if block is None:
            return "no block of the article says it"
        return f"only in the page furniture, block {block['id']}" if block["furniture"] else ""
    names = [p["value"]] + p["aliases"]
    if block is not None and not block["furniture"] and any(_written_in(n, block["text"]) for n in names):
        return ""
    # The model named no block, or one that does not say it: the first block
    # of the article that does is the evidence, as a model often miscounts.
    found = next((b for b in blocks.values() if not b["furniture"] and any(_written_in(n, b["text"]) for n in names)),
                 None)
    if found is not None:
        p["block"] = found["id"]
        return ""
    if block is not None and block["furniture"]:
        return f"only in the page furniture, block {block['id']}"
    return "no block of the article says it"


def _object(template: str, label: str, fields: list, new: bool = False) -> dict:
    return {"as": "object", "template": template, "fields": fields, "label": label, "new": new}


def _galaxy(hit: tuple, what: str) -> dict:
    value, tag = hit
    return {"as": "galaxy", "tag": tag, "cluster": value, "label": tag, "what": what}


def _attribute(type_: str, category: str, label: str) -> dict:
    return {"as": "attribute", "type": type_, "category": category, "label": label}


def _report(why: str) -> dict:
    return {"as": "report", "label": f"Diamond Model report only: {why}"}


def mapping(p: dict, known: dict, forced: bool = False) -> tuple:
    """What a value becomes in MISP, as (mapping, why it is left out). With
    ``forced``, as for a value the analyst put back, it becomes the nearest
    thing MISP has rather than being left out."""
    names = [p["value"]] + p.get("aliases", [])
    kind, vertex = p["kind"], p["vertex"]
    if p.get("candidate") is not None:
        if kind == "cve":
            return _object("vulnerability", f"vulnerability object, id {p['value']}",
                           [{"relation": "id", "value": p["value"]}]), ""
        if p["role"] == "reference":
            if kind == "url":
                return _attribute("link", "External analysis", "link attribute, the research it cites"), ""
            if not forced:
                return None, "a reference to the research, not part of the activity"
        type_, category = ATTRIBUTE_TYPES.get(kind, ("text", "Other"))
        return _attribute(type_, category, f"{type_} attribute"), ""
    if kind == "technique":
        tid = technique_id(p["value"])
        hit = known.get("techniques", {}).get(tid)
        if hit:
            return _galaxy(hit, "ATT&CK"), ""
        if not forced:
            return None, "not a technique of the MISP ATT&CK galaxy"
        return _object("attack-pattern", "attack-pattern object, not in the ATT&CK galaxy",
                       [{"relation": "name", "value": p["value"]}], new=True), ""
    if kind == "filename":
        return _object("file", "file object, filename", [{"relation": "filename", "value": p["value"]}]), ""
    cve = CVE_RE.search(p["value"]) if kind == "exploit" else None
    if cve:
        cve = cve.group(0).upper()
        return _object("vulnerability", f"vulnerability object, id {cve}", [{"relation": "id", "value": cve}]), ""
    if vertex == "adversary":
        hit = _find(known.get("actors", {}), names)
        if hit:
            return _galaxy(hit, "threat actor"), ""
        return _object("intrusion-set", "intrusion-set object: in no threat actor galaxy",
                       [{"relation": "name", "value": p["value"]}], new=True), ""
    if vertex == "capability" or kind in ("malware", "tool"):
        hit = _find(known.get("malware", {}), names)
        if hit:
            return _galaxy(hit, "malware"), ""
        return _object("malware", "malware object: in no galaxy",
                       [{"relation": "name", "value": p["value"]}, {"relation": "is_family", "value": True}],
                       new=True), ""
    if vertex == "victim" and kind in ("sector", "country", "region"):
        hit = _find(known.get("sectors" if kind == "sector" else "countries", {}), names)
        if hit:
            return _galaxy(hit, kind), ""
        if not forced:
            return None, f"not in the MISP {kind} galaxy"
    return _report("MISP has no attribute or galaxy for it"), ""


def _made(m: dict, value: str):
    """What an item becomes in MISP, to tell two values that become the same
    thing apart from two that do not: a CVE named as an exploit and found as an
    indicator is one vulnerability object. None for a line of the report."""
    if m["as"] == "galaxy":
        return ("galaxy", m["tag"])
    if m["as"] == "object":
        return ("object", m["template"], json.dumps(m["fields"], sort_keys=True))
    if m["as"] == "attribute":
        return ("attribute", m["type"], value)
    return None


def _ticked(p: dict, m: dict) -> bool:
    """Whether an item starts ticked: not what is historical, nor a suspicion
    that would become a galaxy tag."""
    return p["assertion"] != "historical" and not (p["assertion"] == "suspected" and m["as"] == "galaxy")


def _to_ids(p: dict) -> bool:
    """Whether an item starts with to_ids on: an indicator the article reports
    or observed, and not a link to the research it cites."""
    return p["candidate"] is not None and p["assertion"] in ("observed", "reported") and p["role"] != "reference"


def _relationships(answer: dict, items: list, blocks: dict, merged: dict) -> list:
    """The relationships between items. ``merged`` holds the values left out as
    the same in MISP as an item, by key, so a relationship naming one of them
    goes to that item."""
    by_key = {}
    for item in items:
        by_key.setdefault(_key(item["value"]), item)
    for key, item in merged.items():
        by_key.setdefault(key, item)
    rels, seen = [], set()
    for raw in answer.get("relationships") if isinstance(answer.get("relationships"), list) else []:
        if not isinstance(raw, dict):
            continue
        source, target = by_key.get(_key(raw.get("source"))), by_key.get(_key(raw.get("target")))
        rtype = _text(raw.get("type"), 40).lower()
        block = blocks.get(_int(raw.get("block")))
        if not (source and target and source is not target and rtype in RELATIONSHIPS and block
                and not block["furniture"]):
            continue
        if (source["id"], rtype, target["id"]) in seen:
            continue
        seen.add((source["id"], rtype, target["id"]))
        # An object reference starts at an object and points at an object or
        # an attribute; anything else is written in the report.
        reference = source["map"]["as"] == "object" and target["map"]["as"] in ("object", "attribute")
        rels.append({"source": source["id"], "type": rtype, "target": target["id"], "block": block["id"],
                     "reference": reference})
    return rels


def _meta(answer: dict, blocks: dict) -> dict:
    meta = {}
    raw = answer.get("meta") if isinstance(answer.get("meta"), dict) else {}
    for key in ("motivation", "impact", "timeline"):
        item = raw.get(key)
        text = _text(item.get("text"), 600) if isinstance(item, dict) else ""
        block = blocks.get(_int(item.get("block"))) if isinstance(item, dict) else None
        meta[key] = {"text": text, "block": block["id"]} if text and block and not block["furniture"] else None
    return meta


def check(answer: dict, blocks: list, cands: list, known: dict) -> dict:
    """The model's answer with only what holds, each item with what it becomes
    in MISP and whether it starts ticked, and "left_out" with why for the rest.

    ``known`` is what galaxy_index made of the galaxies: "actors", "malware",
    "sectors" and "countries", and "techniques" by ATT&CK id.
    """
    by_id = {b["id"]: b for b in blocks}
    by_n = {c["n"]: c for c in cands}
    acts = _activities(answer)
    act_ids = {a["id"] for a in acts}
    main = next(a["id"] for a in acts if a["main"])
    items, left_out, seen, placed, made, merged = [], [], set(), set(), {}, {}
    for vertex in VERTICES:
        for raw in (answer.get(vertex) if isinstance(answer.get(vertex), list) else [])[:200]:
            p = _proposal(vertex, raw, by_n, act_ids, main)
            if p is None:
                continue
            key = (vertex, _key(p["value"]))
            if key in seen:
                continue
            seen.add(key)
            if p["candidate"] is not None:
                placed.add(p["candidate"])
            why = _failure(p, by_id, by_n)
            m, unmapped = (None, "") if why else mapping(p, known)
            same = made.get(_made(m, p["value"])) if m else None
            if same:
                why = f"the same in MISP as {same['value']}: {m['label']}"
                merged[_key(p["value"])] = same
            if why or m is None:
                left_out.append({**p, "id": f"l{len(left_out) + 1}", "why": why or unmapped})
                continue
            items.append({**p, "id": f"i{len(items) + 1}", "map": m, "ticked": _ticked(p, m),
                          "to_ids": _to_ids(p)})
            if _made(m, p["value"]):
                made[_made(m, p["value"])] = items[-1]
    verdicts = {}
    for raw in answer.get("candidates") if isinstance(answer.get("candidates"), list) else []:
        if isinstance(raw, dict) and _int(raw.get("candidate")) in by_n:
            verdicts[_int(raw.get("candidate"))] = _text(raw.get("why"), 200)
    for c in cands:
        if c["n"] in placed:
            continue
        own = [n for n in c["blocks"] if not by_id[n]["furniture"]]
        if c["furniture"]:
            first = by_id[c["blocks"][0]]
            why = f"only in the page furniture, block {first['id']}: \"{_shorten(first['text'])}\""
        else:
            why = verdicts.get(c["n"]) or "the model did not place it in an activity"
        left_out.append({"id": f"l{len(left_out) + 1}", "vertex": "capability" if c["kind"] == "cve" else
                         "infrastructure", "kind": c["kind"], "value": c["value"], "candidate": c["n"], "role": "",
                         "assertion": "reported", "activity": main, "block": (own or c["blocks"])[0],
                         "aliases": [], "why": why})
    return {
        "schema": SCHEMA_VERSION,
        "title": _text(answer.get("title"), 200),
        "summary": _text(answer.get("summary"), 1500),
        "activities": acts,
        "items": items,
        "relationships": _relationships(answer, items, by_id, merged),
        "left_out": left_out,
        "meta": _meta(answer, by_id),
    }


def put_back(extraction: dict, left_id: str, known: dict) -> dict | None:
    """Move a left-out value back to the items, unticked and with to_ids off, as
    the nearest thing MISP has for it. Returns the item, or None when there is
    no such value."""
    entry = next((e for e in extraction["left_out"] if e["id"] == left_id), None)
    if entry is None:
        return None
    p = {k: v for k, v in entry.items() if k not in ("id", "why")}
    if p["assertion"] in ("negated", "referenced"):
        p["assertion"] = "reported"
    if p["role"] in ("page", "benign"):
        p["role"] = ""
    m, _ = mapping(p, known, forced=True)
    used = {int(i["id"][1:]) for i in extraction["items"]}
    item = {**p, "id": f"i{max(used, default=0) + 1}", "map": m, "ticked": False, "to_ids": False}
    extraction["items"].append(item)
    extraction["left_out"].remove(entry)
    return item


# ── The Diamond Model report ─────────────────────────────────────────────────

def _md(text: str) -> str:
    """Text from the article or the model, so that it reads as text in Markdown."""
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", text)


def diamond_markdown(extraction: dict, blocks: list, source: dict) -> str:
    """The event report that writes the Diamond Model out, per activity, each
    ticked value with the paragraph it was read from, so it reads without
    zsazsa."""
    by_id = {b["id"]: b for b in blocks}
    items = [i for i in extraction["items"] if i["ticked"]]
    by_item = {i["id"]: i for i in extraction["items"]}
    lines = [f"*Extracted from \"{_md(source.get('title', ''))}\", {_md(source.get('label', ''))}, "
             f"{source.get('date', '')}.*"]
    if extraction.get("summary"):
        lines += ["", _md(extraction["summary"])]
    for act in extraction["activities"]:
        mine = [i for i in items if i["activity"] == act["id"]]
        if not mine and not act["main"]:
            continue
        lines += ["", f"## {_md(act['name'])}" + (" (main activity)" if act["main"] else "")]
        for vertex in VERTICES:
            values = [i for i in mine if i["vertex"] == vertex]
            lines += ["", f"### {VERTEX_LABELS[vertex]}"]
            if not values:
                lines.append("The article states none.")
            for i in values:
                block = by_id.get(i["block"])
                how = "added by the analyst" if i.get("added") else i["assertion"]
                what = f"{i['kind']}, {how}" + (f", {i['role']}" if i.get("role") else "")
                lines.append(f"- **{_md(i['value'])}** ({_md(what)})" + (f", block {i['block']}" if block else ""))
                if block:
                    lines.append(f"  > {_md(_shorten(block['text'], _QUOTE_CHARS))}")
    rels = [r for r in extraction["relationships"]
            if by_item.get(r["source"], {}).get("ticked") and by_item.get(r["target"], {}).get("ticked")]
    if rels:
        lines += ["", "## Relationships"]
        for r in rels:
            lines.append(f"- {_md(by_item[r['source']]['value'])} *{r['type']}* {_md(by_item[r['target']]['value'])}, "
                         f"block {r['block']}")
    meta = [(k, v) for k, v in (extraction.get("meta") or {}).items() if v]
    if meta:
        lines += ["", "## Meta-features"]
        lines += [f"- {k.capitalize()}: {_md(v['text'])} (block {v['block']})" for k, v in meta]
    return "\n".join(lines)
