"""An article extracted into a MISP event: the draft on zsazsa's own MISP, the
analyst's review and edits, and the push to a MISP server of data collection.

core.article_extract reads the article and checks the model's answer. This
module writes what holds to a draft event that extends the article's event,
keeps the review in that event as a JSON attachment, applies the analyst's
changes with PyMISP and pushes the event to the server the analyst picks.

An article has one draft, found by the article event's UUID in the draft's
record, and the draft keeps its own UUID wherever it is pushed. Its UUID is a
new one: MISP blocks the UUID of an event that was deleted, so a UUID that
followed from the article's could never be used again once a draft was
deleted. The draft is an ordinary MISP event with the
`zsazsa-article-extraction` object, the local tag
`zsazsa:type="article-extraction"` while it is a draft (so no indicator feed
reads it) and `zsazsa:extraction="review"` or `"pushed"`. The state is

    {"extraction": what core.article_extract.check() made of the answer,
     "blocks": the article's blocks, "candidates": its indicators,
     "source": where the article is from,
     "made": {item id: {"uuid" or "tag", "ts"}}, the MISP element made of each
             ticked item and its timestamp when zsazsa wrote it,
     "references": {relationship key: reference UUID},
     "diamond": {"uuid", "ts"}, the Diamond Model report,
     "hand_tags": the tags the analyst added in the editor; a galaxy cluster among
                  them is an item of the Diamond Model too, marked "added",
     "source_tags": the galaxy clusters the draft took over from the article's event,
     "meta": the model, the prompt's version, when and by whom it was extracted,
     "pushes": [{"target", "label", "at", "by", "published", "distribution", "tlp", "uuids", "tags", "record",
                 "url"}]}

An element whose timestamp is newer than "ts" was changed by the analyst, and
extracting again leaves it alone.
"""

import base64
import contextlib
import copy
import datetime
import hashlib
import json
import logging
import os
import threading
import time
import uuid as uuidlib

import pymisp
import requests
from pymisp import MISPAttribute, MISPEvent, MISPEventReport, MISPObject, MISPObjectReference

import config
from core import article_extract, indicators
from webapp import audit, collection_cache, job_store, misp_store

logger = logging.getLogger(__name__)

OBJECT = "zsazsa-article-extraction"
TAG_RECORD = 'zsazsa:type="article-extraction"'
TAG_STATE = "zsazsa:extraction="
TAG_REVIEW = 'zsazsa:extraction="review"'
TAG_PUSHED = 'zsazsa:extraction="pushed"'
STATE_COMMENT = "zsazsa:extraction-state"
ANSWER_COMMENT = "zsazsa:extraction-answer"
ORIGINAL_REPORT = "Original article"
DIAMOND_REPORT = "Diamond Model"
# What a push to a server with "Include zsazsa header and source" on adds: this
# line on top of the two reports above, and this tag on the event.
CREDIT_HEADER = ("*Extracted with zsazsa, a CTI program management and production platform built around MISP - "
                 "<https://zsazsa-project.org/>*")
CREDIT_TAG = 'curation:source="zsazsa"'
AUDIT_TYPE = "article-extraction"
JOB_ACTION = "article-extract"

# The galaxies a value is checked against, by what it names, in the order a
# name is looked up in.
GALAXY_MALPEDIA = "1d1c9af9-37fa-4deb-a928-f9b0abc7354a"
GALAXY_MITRE_MALWARE = "d752161c-78f6-11e7-a0ea-bfa79b407ce4"
GALAXY_MITRE_TOOL = "d5cbd1a2-78f6-11e7-a833-7b9bccca9649"
GALAXY_INTRUSION_SET = "1023f364-7831-11e7-8318-43b5531983ab"
GALAXY_REGION = "d151a79a-e029-11e9-9409-f3e0cf3d93aa"
CHECKED_AGAINST = {
    "actors": (misp_store.GALAXY_THREAT_ACTOR, GALAXY_INTRUSION_SET),
    "malware": (GALAXY_MALPEDIA, GALAXY_MITRE_MALWARE, GALAXY_MITRE_TOOL),
    "sectors": (misp_store.GALAXY_SECTOR,),
    "countries": (misp_store.GALAXY_COUNTRY, GALAXY_REGION),
}
# The galaxies the editor offers clusters from.
EDITOR_GALAXIES = {
    "threat-actor": ("Threat actor", misp_store.GALAXY_THREAT_ACTOR),
    "intrusion-set": ("Intrusion set (ATT&CK)", GALAXY_INTRUSION_SET),
    "malpedia": ("Malpedia", GALAXY_MALPEDIA),
    "mitre-malware": ("Malware (ATT&CK)", GALAXY_MITRE_MALWARE),
    "mitre-tool": ("Tool (ATT&CK)", GALAXY_MITRE_TOOL),
    "attack-pattern": ("Attack pattern (ATT&CK)", misp_store.GALAXY_MITRE_ATTACK),
    "sector": ("Sector", misp_store.GALAXY_SECTOR),
    "country": ("Country", misp_store.GALAXY_COUNTRY),
    "region": ("Region", GALAXY_REGION),
}

# The vertex of the Diamond Model, and the kind of value, that a cluster the
# analyst tags the draft with in the editor fills, by its galaxy.
_HAND_TAG_VERTICES = {
    "misp-galaxy:threat-actor": ("adversary", "actor"),
    "misp-galaxy:mitre-intrusion-set": ("adversary", "actor"),
    "misp-galaxy:malpedia": ("capability", "malware"),
    "misp-galaxy:mitre-malware": ("capability", "malware"),
    "misp-galaxy:mitre-tool": ("capability", "tool"),
    "misp-galaxy:mitre-attack-pattern": ("capability", "technique"),
    "misp-galaxy:sector": ("victim", "sector"),
    "misp-galaxy:country": ("victim", "country"),
    "misp-galaxy:target-information": ("victim", "country"),
    "misp-galaxy:region": ("victim", "region"),
}
THREAT_LEVELS = {1: "High", 2: "Medium", 3: "Low", 4: "Undefined"}
ANALYSIS = {0: "Initial", 1: "Ongoing", 2: "Completed"}
DISTRIBUTIONS = {0: "Your organisation only", 1: "This community only", 2: "Connected communities",
                 3: "All communities", 5: "Inherit event"}
# How far an event of each TLP may be shared. TLP:AMBER+STRICT and TLP:RED
# stay in the organisation and go only to zsazsa's own MISP.
TLP_MAX_DISTRIBUTION = {"clear": 3, "green": 2, "amber": 1, "amber+strict": 0, "red": 0}
OWN_ONLY_TLP = ("amber+strict", "red")

_write_lock = threading.Lock()


class ExtractionError(Exception):
    """What the analyst is told when an extraction, a change or a push cannot be done."""


class TargetUnreachable(ExtractionError):
    """The MISP server the event goes to did not answer."""


def get_draft(uuid: str):
    """The draft event ``uuid``, or None when it names any other event."""
    return misp_store._zsazsa_event(uuid, OBJECT, TAG_RECORD)


def find_draft(source_uuid: str):
    """The draft of an article event, or None: the newest extraction whose
    record names that event. Raises ExtractionError when MISP cannot say, since
    taking that for no draft would make a second one beside the reviewed one."""
    try:
        # The tags are local, which MISP leaves out of the events it finds for
        # a key with sync permission unless it is asked for them.
        found = misp_store._misp().search(controller="events", value=str(source_uuid), tags=[TAG_RECORD, TAG_PUSHED],
                                          excludeLocalTags=False, pythonify=True)
    except Exception as exc:
        logger.warning("article extraction: could not ask MISP for the draft of %s: %s", source_uuid, exc)
        found = None
    if not isinstance(found, list):
        raise ExtractionError("MISP could not say whether this article has a draft already. Try again.")
    drafts = [e for e in found if misp_store._obj_attr(misp_store._get_obj(e, OBJECT), "source-uuid") == source_uuid]
    return max(drafts, key=lambda e: int(e.id or 0), default=None)


def running_job(source_uuid: str):
    """The extraction job of an article event that is still going, or None."""
    return job_store.in_flight_for(source_uuid, JOB_ACTION)


def state_tag(event) -> str:
    names = {t.name for t in getattr(event, "tags", []) or []}
    return "pushed" if TAG_PUSHED in names else "review"


# ── The galaxies ─────────────────────────────────────────────────────────────

def known() -> dict:
    """What a value is checked against, as core.article_extract takes it."""
    found = {}
    for key, galaxies in CHECKED_AGAINST.items():
        tags = {}
        for galaxy in galaxies:
            for value, tag in misp_store._galaxy_tag_map(galaxy).items():
                tags.setdefault(value, tag)
        if not tags:
            logger.warning("article extraction: no %s galaxy could be read, so no value becomes a tag of it", key)
        found[key] = article_extract.galaxy_index(tags)
    found["techniques"] = {}
    for value, tag in misp_store._galaxy_tag_map(misp_store.GALAXY_MITRE_ATTACK).items():
        tid = article_extract.technique_id(value)
        if tid:
            found["techniques"].setdefault(tid, (value, tag))
    return found


def galaxy_clusters(galaxy: str, query: str, limit: int = 20) -> list:
    """Clusters of one of the editor's galaxies whose name has ``query``."""
    if galaxy not in EDITOR_GALAXIES:
        return []
    wanted = query.strip().lower()
    tags = misp_store._galaxy_tag_map(EDITOR_GALAXIES[galaxy][1])
    hits = [(value, tag) for value, tag in tags.items() if wanted in value.lower()]
    hits.sort(key=lambda h: (not h[0].lower().startswith(wanted), h[0].lower()))
    return [{"value": v, "tag": t} for v, t in hits[:limit]]


_tag_cache = {"at": 0.0, "tags": []}
_TAG_TTL = 600


def tag_suggestions(query: str, limit: int = 15) -> list:
    """Tags zsazsa's MISP has, with ``query`` in them, as {"name", "local_only",
    "taxonomy"}: MISP refuses a local-only tag, such as a workflow state, as a
    global one. The tags of an enabled taxonomy come first, and without a
    query they are all there is; a feed leaves many other tags behind. Not
    galaxies, zsazsa's own or the TLP, which the editor sets on its own."""
    if time.time() - _tag_cache["at"] > _TAG_TTL:
        misp = misp_store._misp()
        try:
            tags = misp.tags(pythonify=True)
            tags = tags if isinstance(tags, list) else []
            taxonomies = misp.taxonomies(pythonify=True)
            enabled = {x.namespace.lower() for x in taxonomies if getattr(x, "enabled", False)} \
                if isinstance(taxonomies, list) else set()
        except Exception as exc:
            logger.warning("article extraction: could not read the tags of zsazsa's MISP: %s", exc)
            tags, enabled = [], set()
        found = [{"name": t.name, "local_only": bool(getattr(t, "local_only", False)),
                  "taxonomy": t.name.split(":", 1)[0].lower() in enabled} for t in tags
                 if t.name and t.name == t.name.strip()
                 and not t.name.lower().startswith(("misp-galaxy:", "zsazsa:", "tlp:"))]
        _tag_cache.update(at=time.time(), tags=sorted(found, key=lambda t: t["name"].lower()))
    wanted = query.strip().lower()
    hits = [t for t in _tag_cache["tags"] if wanted in t["name"].lower() and (wanted or t["taxonomy"])]
    hits.sort(key=lambda t: (not t["taxonomy"], not t["name"].lower().startswith(wanted), t["name"].lower()))
    return hits[:limit]


def _local_only(misp, name: str) -> bool:
    """Whether MISP allows the tag only as a local tag."""
    try:
        found = misp.search_tags(name, strict_tagname=True, pythonify=True)
    except Exception as exc:
        logger.warning("article extraction: could not look up the tag %s: %s", name, exc)
        return False
    return isinstance(found, list) and any(getattr(t, "local_only", False) for t in found)


# ── Object templates and attribute types ─────────────────────────────────────

_PYMISP_DATA = os.path.join(os.path.dirname(pymisp.__file__), "data")


def _describe_types() -> dict:
    with open(os.path.join(_PYMISP_DATA, "describeTypes.json")) as fh:
        data = json.load(fh)
    return data.get("result", data)


_TYPES = _describe_types()


def attribute_types() -> dict:
    """Each attribute type with the categories it may have and its default one."""
    return {t: {"categories": [c for c, types in _TYPES["category_type_mappings"].items() if t in types],
                "default": _TYPES["sane_defaults"].get(t, {}).get("default_category", ""),
                "to_ids": bool(_TYPES["sane_defaults"].get(t, {}).get("to_ids"))}
            for t in _TYPES["types"]}


_TEMPLATES = os.path.join(_PYMISP_DATA, "misp-objects", "objects")


def templates() -> list:
    """The object templates PyMISP has, by name, with their description."""
    out = []
    for name in sorted(os.listdir(_TEMPLATES)):
        try:
            with open(os.path.join(_TEMPLATES, name, "definition.json")) as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        out.append({"name": d["name"], "description": d.get("description", ""), "category": d.get("meta-category")})
    return out


def template(name: str) -> dict | None:
    """One template's fields: relation, attribute type, whether it may repeat."""
    # The path is the one of a template PyMISP lists, never built from the name.
    path = {n: os.path.join(_TEMPLATES, n, "definition.json") for n in os.listdir(_TEMPLATES)}.get(name)
    if path is None:
        return None
    with open(path) as fh:
        d = json.load(fh)
    fields = [{"relation": rel, "type": a["misp-attribute"], "multiple": bool(a.get("multiple")),
               "priority": a.get("ui-priority", 0), "description": a.get("description", "")}
              for rel, a in d["attributes"].items()]
    fields.sort(key=lambda f: (-f["priority"], f["relation"]))
    return {"name": name, "description": d.get("description", ""), "required": d.get("required", []),
            "required_one_of": d.get("requiredOneOf", []), "fields": fields}


# ── The state, kept in the draft ─────────────────────────────────────────────

def _attach(misp, event_uuid, filename, payload: dict, comment: str) -> str:
    attr = MISPAttribute()
    attr.type, attr.category, attr.value, attr.comment = "attachment", "External analysis", filename, comment
    attr.data = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    attr.to_ids, attr.distribution, attr.disable_correlation = False, 0, True
    return misp_store._check(misp.add_attribute(event_uuid, attr, pythonify=True), f"attach {filename}").uuid


def _attachments(event, comment: str) -> list:
    return [a for a in getattr(event, "attributes", []) or []
            if a.type == "attachment" and getattr(a, "comment", "") == comment and not getattr(a, "deleted", False)]


def load_state(event) -> dict:
    files = _attachments(event, STATE_COMMENT)
    if not files:
        raise ExtractionError("The draft has no extraction state. Extract the article again.")
    newest = max(files, key=lambda a: int(a.id or 0))
    return json.loads(misp_store.fetch_attachment(newest.uuid).data.getvalue())


def save_state(misp, event, state: dict) -> None:
    """Attach the state under a new name, then drop the ones before it, so a
    failure leaves the state that was."""
    before = _attachments(event, STATE_COMMENT)
    _attach(misp, event.uuid, f"extraction-{int(time.time() * 1000)}.json", state, STATE_COMMENT)
    for old in before:
        result = misp.delete_attribute(old.uuid, hard=True)
        if isinstance(result, dict) and "errors" in result and not misp_store._is_not_found(result):
            logger.warning("article extraction %s: could not delete an old state: %s", event.uuid, result["errors"])


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _ts(value) -> int:
    if isinstance(value, datetime.datetime):
        return int(value.timestamp())
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# ── The elements of the event ────────────────────────────────────────────────

def _live(items):
    return [i for i in items or [] if not getattr(i, "deleted", False)]


def _attributes(event):
    return {a.uuid: a for a in _live(getattr(event, "attributes", []))}


def _objects(event):
    return {o.uuid: o for o in _live(getattr(event, "objects", []))}


def _reports(event):
    return {r.uuid: r for r in _live(getattr(event, "event_reports", []))}


def _tag_names(event, local=None) -> set:
    return {t.name for t in getattr(event, "tags", []) or []
            if local is None or bool(getattr(t, "local", False)) == local}


def _object_ts(obj) -> int:
    return max([_ts(getattr(obj, "timestamp", 0))] + [_ts(getattr(a, "timestamp", 0)) for a in _live(obj.attributes)])


def _element(event, made: dict):
    """The element an item was made into, and its timestamp, or (None, 0)."""
    if "tag" in made:
        return (made["tag"], 0) if made["tag"] in _tag_names(event) else (None, 0)
    if made.get("uuid") in _attributes(event):
        a = _attributes(event)[made["uuid"]]
        return a, _ts(getattr(a, "timestamp", 0))
    if made.get("uuid") in _objects(event):
        o = _objects(event)[made["uuid"]]
        return o, _object_ts(o)
    return None, 0


def _activity_name(extraction: dict, item: dict) -> str:
    return next((a["name"] for a in extraction["activities"] if a["id"] == item["activity"]), "")


def _comment(extraction: dict, item: dict) -> str:
    parts = [item["role"]] if item.get("role") else []
    parts.append(_activity_name(extraction, item))
    text = ": ".join(p for p in parts if p)
    return f"{text} (block {item['block']})" if item.get("block") else text


def _tag(misp, event_uuid, name, local=False):
    result = misp.tag(event_uuid, name, local=local)
    if isinstance(result, dict) and "errors" in result:
        misp_store._ensure_tag(misp, name)
        misp_store._check(misp.tag(event_uuid, name, local=local), f"tag {name}")


def _untag(misp, event_uuid, name):
    result = misp.untag(event_uuid, name)
    if isinstance(result, dict) and "errors" in result and not misp_store._is_not_found(result):
        misp_store._check(result, f"untag {name}")


def _new_object(extraction: dict, item: dict) -> MISPObject:
    m = item["map"]
    obj = MISPObject(m["template"], standalone=False)
    obj.comment = _comment(extraction, item)
    for n, field in enumerate(m["fields"]):
        value = field["value"]
        if value is True:
            value = "1"
        obj.add_attribute(field["relation"], value=str(value), to_ids=bool(item["to_ids"]) and n == 0,
                          disable_correlation=field["relation"] in ("is_family",))
    return obj


def _add_element(misp, event, extraction: dict, item: dict) -> dict:
    """Write one ticked item to the draft, and return what it was made into.
    What the event has already, the article's context or the analyst's, is
    not added again, and is not the model's to remove later (ts -1)."""
    m = item["map"]
    if m["as"] == "galaxy":
        if m["tag"] in _tag_names(event):
            # The article's own context, or the analyst's: not the model's to remove.
            return {"tag": m["tag"], "ts": -1}
        _tag(misp, event.uuid, m["tag"])
        return {"tag": m["tag"], "ts": None}
    if m["as"] == "attribute":
        same = next((a for a in _attributes(event).values() if a.type == m["type"] and a.value == item["value"]), None)
        if same is not None:
            return {"uuid": same.uuid, "ts": -1}
        attr = MISPAttribute()
        attr.type, attr.category, attr.value = m["type"], m["category"], item["value"]
        attr.to_ids, attr.comment, attr.distribution = bool(item["to_ids"]), _comment(extraction, item), 5
        made = misp_store._check(misp.add_attribute(event.uuid, attr, pythonify=True), f"add {item['value']}")
        return {"uuid": made.uuid, "ts": None}
    if m["as"] == "object":
        # One the analyst changed, which extracting again kept, is not added a second time.
        fields = {(f["relation"], "1" if f["value"] is True else str(f["value"])) for f in m["fields"]}
        same = next((o for o in _objects(event).values() if o.name == m["template"]
                     and fields <= {(a.object_relation, str(a.value)) for a in _live(o.attributes)}), None)
        if same is not None:
            return {"uuid": same.uuid, "ts": -1}
        made = misp_store._check(misp.add_object(event.uuid, _new_object(extraction, item), pythonify=True),
                                 f"add the {m['template']} object {item['value']}")
        return {"uuid": made.uuid, "ts": None}
    return {}


def _drop_element(misp, event, made: dict) -> None:
    if "tag" in made:
        _untag(misp, event.uuid, made["tag"])
    elif made.get("uuid") in _attributes(event):
        misp_store._delete_attribute(misp, made["uuid"], "delete an extracted attribute")
    elif made.get("uuid") in _objects(event):
        result = misp.delete_object(made["uuid"])
        if not misp_store._is_not_found(result):
            misp_store._check(result, "delete an extracted object")


def _set_to_ids(misp, element, to_ids: bool) -> bool:
    """Switch to_ids on an attribute, or on an object's first field. True when it changed."""
    attr = element if isinstance(element, MISPAttribute) else (_live(element.attributes) or [None])[0]
    if attr is None or bool(getattr(attr, "to_ids", False)) == to_ids:
        return False
    attr.to_ids = to_ids
    misp_store._check(misp.update_attribute(attr), "switch to_ids")
    return True


def _element_to_ids(element) -> bool:
    if isinstance(element, MISPAttribute):
        return bool(getattr(element, "to_ids", False))
    if isinstance(element, MISPObject):
        first = (_live(element.attributes) or [None])[0]
        return bool(getattr(first, "to_ids", False)) if first is not None else False
    return False


def _update_event(misp, event, label: str, **changes) -> None:
    """Change fields of the event itself, and nothing of its attributes,
    objects or tags: PyMISP needs the title in any event it sends.

    Who the event is shared with is only sent when it is what changes. MISP
    refuses the distribution of a sharing group without the group, and what was
    read may have been narrowed in MISP since."""
    fields = {k: getattr(event, k, None) for k in ("id", "uuid", "info", "date", "threat_level_id", "analysis")}
    fields = {k: (str(v) if k == "date" else v) for k, v in fields.items() if v not in (None, "")}
    fields.update(changes)
    update = MISPEvent()
    update.from_dict(**fields)
    misp_store._check(misp.update_event(update, event_id=event.id), label)


def _rel_key(rel: dict) -> str:
    return f"{rel['source']}|{rel['type']}|{rel['target']}"


def _sync_references(misp, event, state: dict) -> None:
    """Make the object references of the relationships whose two items are in
    the event, once each."""
    made, refs = state["made"], state.setdefault("references", {})
    objects = _objects(event)
    present = {r.uuid for o in objects.values() for r in o.references}
    for key in [k for k, ref in refs.items() if ref not in present]:
        del refs[key]
    for rel in state["extraction"]["relationships"]:
        key = _rel_key(rel)
        source, target = made.get(rel["source"], {}), made.get(rel["target"], {})
        if not rel["reference"] or key in refs or source.get("uuid") not in objects:
            continue
        if target.get("uuid") not in objects and target.get("uuid") not in _attributes(event):
            continue
        has = next((r for r in _live(objects[source["uuid"]].references)
                    if r.referenced_uuid == target["uuid"] and r.relationship_type == rel["type"]), None)
        if has is not None:
            refs[key] = has.uuid
            continue
        ref = MISPObjectReference()
        ref.object_uuid, ref.referenced_uuid, ref.relationship_type = source["uuid"], target["uuid"], rel["type"]
        ref.comment = f"block {rel['block']}"
        refs[key] = misp_store._check(misp.add_object_reference(ref, pythonify=True), f"reference {rel['type']}").uuid


def _diamond(misp, event, state: dict) -> None:
    """Write the Diamond Model report again, unless the analyst has edited it."""
    content = article_extract.diamond_markdown(state["extraction"], state["blocks"], state["source"])
    have = state.get("diamond") or {}
    report = _reports(event).get(have.get("uuid"))
    if report is not None:
        if have.get("ts") is not None and _ts(report.timestamp) > have["ts"]:
            return
        if report.content == content:
            return
        report.content = content
        misp_store._check(misp.update_event_report(report), "update the Diamond Model report")
        state["diamond"] = {"uuid": report.uuid, "ts": None}
        return
    if have.get("uuid"):
        return  # the analyst deleted it
    new = MISPEventReport()
    new.name, new.content, new.distribution = DIAMOND_REPORT, content, 5
    made = misp_store._check(misp.add_event_report(event.id, new, pythonify=True), "add the Diamond Model report")
    state["diamond"] = {"uuid": made.uuid, "ts": None}


def _stamp(event, state: dict) -> None:
    """Record the timestamp MISP gave each element zsazsa just wrote."""
    for made in state["made"].values():
        if made.get("ts") is None:
            made["ts"] = _element(event, made)[1]
    diamond = state.get("diamond") or {}
    if diamond.get("ts") is None and diamond.get("uuid") in _reports(event):
        diamond["ts"] = _ts(_reports(event)[diamond["uuid"]].timestamp)


def sync_from_event(event, state: dict) -> None:
    """Untick an item whose element the analyst deleted in the editor, take
    the to_ids it has there, and tick one whose cluster they tagged it with."""
    for item in state["extraction"]["items"]:
        made = state["made"].get(item["id"])
        if not made:
            continue
        element, _ = _element(event, made)
        if element is None:
            item["ticked"] = False
            del state["made"][item["id"]]
        elif not isinstance(element, str):
            item["to_ids"] = _element_to_ids(element)
    _take_hand_tags(event, state)


def _take_hand_tags(event, state: dict) -> None:
    """Put a cluster the analyst tagged the draft with in the editor in the
    Diamond Model, as an item of the main activity, or tick the item that
    has it. Unticked in the review, the tag comes off as any item's does."""
    extraction = state["extraction"]
    made = {m.get("tag") for m in state["made"].values()}
    on_event = _tag_names(event)
    for tag in state.get("hand_tags", []):
        place = _HAND_TAG_VERTICES.get(tag.split("=", 1)[0])
        if place is None or tag not in on_event or tag in made:
            continue
        item = next((i for i in extraction["items"] if i["map"].get("tag") == tag), None)
        if item is None:
            vertex, kind = place
            value = tag.split("=", 1)[1].strip('"')
            used = {int(i["id"][1:]) for i in extraction["items"]}
            main = next(a["id"] for a in extraction["activities"] if a["main"])
            item = {"id": f"i{max(used, default=0) + 1}", "vertex": vertex, "kind": kind, "value": value,
                    "candidate": None, "role": "", "assertion": "reported", "activity": main, "block": None,
                    "aliases": [], "map": article_extract._galaxy((value, tag), kind), "to_ids": False,
                    "added": True}
            extraction["items"].append(item)
        item["ticked"] = True
        state["made"][item["id"]] = {"tag": tag, "ts": None}


def _apply_items(misp, event, state: dict) -> None:
    """Bring the draft in line with the ticks and to_ids of the items."""
    for item in state["extraction"]["items"]:
        made = state["made"].get(item["id"])
        element = _element(event, made)[0] if made else None
        if item["ticked"] and element is None and item["map"]["as"] != "report":
            state["made"][item["id"]] = _add_element(misp, event, state["extraction"], item)
        elif not item["ticked"] and element is not None:
            if (made.get("ts") or 0) >= 0:
                _drop_element(misp, event, made)
            del state["made"][item["id"]]
        elif element is not None and not isinstance(element, str):
            if _set_to_ids(misp, element, bool(item["to_ids"])) and (made.get("ts") or 0) >= 0:
                made["ts"] = None


# ── Reading the article and making the draft ─────────────────────────────────

def _source_tags(event) -> tuple:
    """The tags of the article's event the extraction keeps, as (TLP, galaxy
    clusters, local). The clusters are the context analysts gave the article
    on Data collection, such as its countries, sectors and techniques. The
    Admiralty scale rates the source for this organisation, so it is local and
    stays on each server the event is pushed to rather than being shared on
    from there. Without a TLP it is TLP:AMBER, as zsazsa reads an unset one."""
    names = [t.name for t in getattr(event, "tags", []) or []]
    tlp = [n for n in names if n.lower().startswith("tlp:")] or ["tlp:amber"]
    return (tlp, [n for n in names if n.startswith("misp-galaxy:")],
            [n for n in names if n.lower().startswith("admiralty-scale:")])


def event_tlp(event) -> str:
    levels = [t.name for t in getattr(event, "tags", []) or [] if t.name.lower().startswith("tlp:")]
    return misp_store.strictest_tlp(levels) if levels else "amber"


def _prompt_version() -> str:
    """The version of the prompt the model is given: the one the AI settings
    pick for the feature, or the default."""
    from analyser import llm
    from core.ai_config import get_feature

    try:
        prompt = llm.read_prompt(get_feature("extract_article_event").get("prompt") or "extract_article_event.md")
    except OSError:
        return ""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:12]


def read_article(src: dict, source_uuid: str):
    """The article event, its article report and the article's blocks."""
    from webapp.routes.data_collection import _connect_source

    misp, why = _connect_source(src)
    if misp is None:
        raise ExtractionError(why)
    event = misp.get_event(source_uuid, pythonify=True)
    if not event or isinstance(event, dict):
        raise ExtractionError("The article's event could not be read from MISP.")
    reports = misp.get_event_reports(event.id, pythonify=True) or []
    article = collection_cache.article_report(reports if isinstance(reports, list) else [])
    if article is None:
        raise ExtractionError("No report on this event has an article to extract.")
    blocks = article_extract.cut(article.content)
    article_extract.mark_furniture(blocks, event.info or "")
    if not article_extract.article_blocks(blocks):
        raise ExtractionError("The article has no text to extract.")
    return event, article, blocks


def _warninglist_hits(misp, values) -> dict:
    values = [v for v in dict.fromkeys(values) if v]
    if not values:
        return {}
    try:
        answer = misp.values_in_warninglist(values)
    except Exception as exc:
        logger.warning("article extraction: the warninglists could not be asked: %s", exc)
        return {}
    if not isinstance(answer, dict) or "errors" in answer:
        return {}
    return {v: sorted({w.get("name", "") for w in hits if isinstance(w, dict)}) for v, hits in answer.items()
            if isinstance(hits, list) and hits}


def _leave_out_warninglisted(misp, extraction: dict) -> None:
    """An indicator on a warninglist of zsazsa's MISP goes to the left out ones, with the list."""
    found = [i for i in extraction["items"] if i.get("candidate") is not None]
    hits = _warninglist_hits(misp, [i["value"] for i in found])
    for item in found:
        if item["value"] in hits:
            extraction["items"].remove(item)
            entry = {k: v for k, v in item.items() if k not in ("map", "ticked", "to_ids")}
            entry.update(id=f"l{len(extraction['left_out']) + 1}",
                         why="on the warninglist " + ", ".join(f'"{n}"' for n in hits[item["value"]]))
            extraction["left_out"].append(entry)
            extraction["relationships"] = [r for r in extraction["relationships"]
                                           if item["id"] not in (r["source"], r["target"])]


def extract(src: dict, source_uuid: str, user: str, job_id: str = "") -> str:
    """Read an article, have the model answer, check it and write the draft.
    Returns the draft's UUID. Raises ExtractionError with what went wrong."""
    from analyser import llm

    def step(name, state, message=""):
        if job_id:
            job_store.set_step(job_id, name, state, message)

    step("read", "in_progress", "Reading the article")
    event, article, blocks = read_article(src, source_uuid)
    cands = article_extract.candidates(blocks)
    step("read", "completed", f"Read {article_extract.article_blocks(blocks)} blocks of the article, "
                              f"{sum(not c['furniture'] for c in cands)} indicators")
    step("model", "in_progress", "The model reads the article")
    source = {"uuid": event.uuid, "server": src["id"], "label": src["label"], "title": event.info or "",
              "date": str(event.date or ""), "url": misp_store.extract_source_url(event),
              "tlp": event_tlp(event), "sha256": hashlib.sha256(article.content.encode("utf-8")).hexdigest()}
    text = article_extract.model_text({"title": source["title"], "source": src["label"], "date": source["date"]},
                                      blocks, cands)
    with job_store.heartbeat(job_id, "The model reads the article") if job_id else contextlib.nullcontext():
        answer = llm.extract_article_event(text)
    if not answer:
        raise ExtractionError("The model's answer could not be used. Try again; the log says what it answered.")
    step("model", "completed", "The model answered")
    step("check", "in_progress", "Checking the answer against the article and the galaxies")
    extraction = article_extract.check(answer, blocks, cands, known())
    misp = misp_store._misp()
    _leave_out_warninglisted(misp, extraction)
    step("check", "completed", f"{len(extraction['items'])} items kept, {len(extraction['left_out'])} left out")
    step("draft", "in_progress", "Writing the draft MISP event")
    meta = {"model": llm.feature_model("extract_article_event"), "prompt": _prompt_version(), "at": _now(), "by": user}
    with _write_lock:
        uuid = _write_draft(misp, event, article, blocks, cands, source, extraction, answer, meta)
    listed = collection_cache.get_extractions().get(event.uuid)
    if not listed or listed["draft"] != uuid:
        collection_cache.set_extraction(event.uuid, uuid)
    step("draft", "completed", "Wrote the draft")
    return uuid


def _extraction_object(source: dict, meta: dict, reviewed_by: str = "", last_push: str = "") -> MISPObject:
    obj = misp_store._build_obj(OBJECT)
    obj.distribution = 0
    for relation, value in (("source-uuid", source["uuid"]), ("source-server", source["server"]),
                            ("article-sha256", source["sha256"]), ("model", meta["model"]),
                            ("prompt-version", meta["prompt"]), ("schema-version", str(article_extract.SCHEMA_VERSION)),
                            ("extracted-at", meta["at"]), ("extracted-by", meta["by"]),
                            ("reviewed-by", reviewed_by), ("last-push", last_push)):
        misp_store._oa(obj, relation, value)
    return obj


def _write_draft(misp, source_event, article, blocks, cands, source, extraction, answer, meta) -> str:
    tlp, context, local = _source_tags(source_event)
    existing = find_draft(source_event.uuid)
    if existing is not None:
        return _extract_again(misp, existing, blocks, cands, source, extraction, answer, meta, context)
    uuid = str(uuidlib.uuid4())
    new = MISPEvent()
    new.uuid, new.info = uuid, extraction["title"] or source["title"]
    new.date = source["date"] or datetime.date.today().isoformat()
    new.distribution, new.threat_level_id, new.analysis = 0, 4, 0
    new.extends_uuid = source_event.uuid
    for name in tlp + context:
        new.add_tag(name)
    misp_store._add_event(misp, new, local_tags=[TAG_RECORD, TAG_REVIEW] + local, label="extraction draft")
    try:
        event = misp.get_event(uuid, pythonify=True)
        state = {"extraction": extraction, "blocks": blocks, "candidates": cands, "source": source, "made": {},
                 "references": {}, "diamond": {}, "hand_tags": [], "source_tags": context, "pushes": [], "meta": meta}
        if source["url"]:
            link = MISPAttribute()
            link.type, link.category, link.value = "link", "External analysis", source["url"]
            link.to_ids, link.comment, link.distribution = False, "The article", 5
            misp_store._check(misp.add_attribute(uuid, link, pythonify=True), "add the article's link")
        original = MISPEventReport()
        original.name, original.content, original.distribution = ORIGINAL_REPORT, article.content, 5
        misp_store._check(misp.add_event_report(event.id, original, pythonify=True), "add the original article")
        _apply_items(misp, event, state)
        event = misp.get_event(uuid, pythonify=True)
        _sync_references(misp, event, state)
        _diamond(misp, event, state)
        misp_store._check(misp.add_object(uuid, _extraction_object(source, meta), pythonify=True),
                          "add the extraction object")
        _attach(misp, uuid, "answer.json", answer, ANSWER_COMMENT)
        event = misp.get_event(uuid, pythonify=True)
        _stamp(event, state)
        save_state(misp, event, state)
    except Exception:
        misp_store._delete_unfinished(misp, uuid, "article extraction")
        raise
    return uuid


def _extract_again(misp, event, blocks, cands, source, extraction, answer, meta, context=()) -> str:
    """Replace what the model made and nobody changed since, and keep the
    rest: an element the analyst changed, and what they added. A galaxy
    cluster the article's event has gained since, its context from Data
    collection, is added; one the draft had from it before is not added
    again, as the analyst may have removed it."""
    old = load_state(event)
    kept = 0
    for made in old["made"].values():
        element, ts = _element(event, made)
        if element is None:
            continue
        if "tag" in made and made.get("ts") != -1 and made["tag"] not in old.get("hand_tags", []):
            _untag(misp, event.uuid, made["tag"])
        elif "tag" not in made and made.get("ts") is not None and made["ts"] >= 0 and ts <= made["ts"]:
            _drop_element(misp, event, made)
        else:
            kept += 1
    if event.info == old["extraction"].get("title") and extraction["title"]:
        _update_event(misp, event, "rename the draft", info=extraction["title"])
    had = set(old.get("source_tags", []))
    for name in context:
        if name not in had and name not in _tag_names(event):
            _tag(misp, event.uuid, name)
    event = misp.get_event(event.uuid, pythonify=True)
    state = {**old, "extraction": extraction, "blocks": blocks, "candidates": cands, "source": source, "made": {},
             "references": {}, "meta": meta, "source_tags": sorted(had | set(context))}
    _apply_items(misp, event, state)
    event = misp.get_event(event.uuid, pythonify=True)
    _take_hand_tags(event, state)
    _sync_references(misp, event, state)
    _diamond(misp, event, state)
    misp_store._sync_object_attributes(misp, event, OBJECT, _extraction_object(source, meta), "extraction")
    for a in _attachments(event, ANSWER_COMMENT):
        misp_store._delete_attribute(misp, a.uuid, "drop the earlier answer")
    _attach(misp, event.uuid, f"answer-{int(time.time())}.json", answer, ANSWER_COMMENT)
    event = misp.get_event(event.uuid, pythonify=True)
    _stamp(event, state)
    save_state(misp, event, state)
    logger.info("article extraction %s: extracted again, kept %d element(s) the analyst changed", event.uuid, kept)
    return event.uuid


# ── The review ───────────────────────────────────────────────────────────────

def review_view(event, state: dict) -> dict:
    """What the review page needs, the draft's own title and to_ids included."""
    sync_from_event(event, state)
    return {"uuid": event.uuid, "title": event.info, "state": state_tag(event), "source": state["source"],
            "meta": state.get("meta", {}), "extraction": state["extraction"], "blocks": state["blocks"],
            "candidates": state["candidates"], "pushes": state.get("pushes", [])}


def save_review(uuid: str, sent: dict, user: str) -> dict:
    """Apply what the analyst left on the review page to the draft.

    ``sent`` is {"title", "items": [{"id", "ticked", "to_ids"}], "put_back": [left-out ids]}.
    What it does not name stays as the draft has it: the page puts a value back
    with "put_back" alone, without saving the rest of the review.
    """
    misp = misp_store._misp()
    with _write_lock:
        event = get_draft(uuid)
        if event is None:
            raise ExtractionError("No such extraction.")
        state = load_state(event)
        sync_from_event(event, state)
        extraction = state["extraction"]
        galaxies = None
        for left_id in sent.get("put_back") or []:
            galaxies = galaxies or known()
            article_extract.put_back(extraction, str(left_id), galaxies)
        by_id = {i["id"]: i for i in extraction["items"]}
        for change in sent.get("items") or []:
            item = by_id.get(change.get("id")) if isinstance(change, dict) else None
            if item is not None:
                item["ticked"] = bool(change.get("ticked"))
                item["to_ids"] = bool(change.get("to_ids"))
        _apply_items(misp, event, state)
        title = " ".join(str(sent.get("title") or "").split())[:200]
        if title and title != event.info:
            _update_event(misp, event, "rename the draft", info=title)
        event = misp.get_event(uuid, pythonify=True)
        _sync_references(misp, event, state)
        _diamond(misp, event, state)
        misp_store._sync_object_attributes(misp, event, OBJECT, _extraction_object(
            state["source"], state["meta"], reviewed_by=user, last_push=_last_push(state)), "extraction")
        event = misp.get_event(uuid, pythonify=True)
        _stamp(event, state)
        save_state(misp, event, state)
    ticked = sum(i["ticked"] for i in extraction["items"])
    audit.record("review", AUDIT_TYPE, entity_id=uuid, entity_label=event.info,
                 details=f"{ticked} of {len(extraction['items'])} items ticked", user=user)
    return review_view(event, state)


def _last_push(state: dict) -> str:
    last = (state.get("pushes") or [None])[-1]
    return f"{last['label']}, {last['at']}, by {last['by']}" if last else ""


# ── The editor ───────────────────────────────────────────────────────────────

def _is_own_attribute(a) -> bool:
    return a.type == "attachment" and getattr(a, "comment", "") in (STATE_COMMENT, ANSWER_COMMENT)


def editor_view(event) -> dict:
    """The draft as the editor shows it: what is pushed, and zsazsa's own
    parts (its tags and its record) apart."""
    objects = _objects(event)
    labels = {**{a.uuid: f"{a.type} {a.value}" for a in _attributes(event).values()},
              **{o.uuid: f"{o.name} {next((a.value for a in _live(o.attributes)), '')}".strip()
                 for o in objects.values()}}
    tags = [{"name": t.name, "local": bool(getattr(t, "local", False)), "own": t.name.startswith("zsazsa:"),
             "galaxy": t.name.startswith("misp-galaxy:"), "colour": getattr(t, "colour", "") or ""}
            for t in getattr(event, "tags", []) or []]
    attrs = [{"uuid": a.uuid, "category": a.category, "type": a.type, "value": a.value, "comment": getattr(a, "comment", "") or "",
              "to_ids": bool(getattr(a, "to_ids", False)), "correlation": not bool(getattr(a, "disable_correlation", False)),
              "distribution": int(getattr(a, "distribution", 5) or 0)}
             for a in _attributes(event).values() if not _is_own_attribute(a)]
    objs = []
    for o in objects.values():
        if o.name == OBJECT:
            continue
        objs.append({"uuid": o.uuid, "name": o.name, "comment": getattr(o, "comment", "") or "",
                     "fields": [{"uuid": a.uuid, "relation": a.object_relation, "type": a.type, "value": a.value,
                                 "to_ids": bool(getattr(a, "to_ids", False))} for a in _live(o.attributes)],
                     "references": [{"uuid": r.uuid, "type": r.relationship_type,
                                     "target": r.referenced_uuid,
                                     "target_label": labels.get(r.referenced_uuid, r.referenced_uuid)}
                                    for r in _live(o.references)]})
    reports = [{"uuid": r.uuid, "name": r.name, "content": r.content or "", "original": r.name == ORIGINAL_REPORT}
               for r in _reports(event).values()]
    return {"uuid": event.uuid, "info": event.info, "date": str(event.date or ""),
            "threat_level_id": int(event.threat_level_id or 4), "analysis": int(event.analysis or 0),
            "extends_uuid": getattr(event, "extends_uuid", "") or "", "state": state_tag(event),
            "tags": tags, "attributes": attrs, "objects": objs, "reports": reports,
            "counts": {"attributes": len(attrs), "objects": len(objs), "galaxies": sum(t["galaxy"] for t in tags),
                       "tags": sum(not t["galaxy"] and not t["own"] for t in tags),
                       "to_ids": sum(a["to_ids"] for a in attrs) + sum(f["to_ids"] for o in objs for f in o["fields"]),
                       "references": sum(len(o["references"]) for o in objs), "reports": len(reports)},
            "misp_json": json.dumps(portable(event, None, None)[0], indent=2)}


def changes(uuid: str) -> list:
    rows = audit.for_entity(AUDIT_TYPE, uuid, limit=40)
    return [{"at": r["timestamp"], "user": r["user"], "action": r["action"], "details": r["details"] or ""}
            for r in rows]


def _clean(value, limit=2000) -> str:
    return str(value if value is not None else "").strip()[:limit]


def _edit(uuid: str, user: str, what: str, change) -> dict:
    """Run one change of the editor on the draft, audit it, and return the
    draft as the editor shows it."""
    misp = misp_store._misp()
    with _write_lock:
        event = get_draft(uuid)
        if event is None:
            raise ExtractionError("No such extraction.")
        change(misp, event)
        event = misp.get_event(uuid, pythonify=True)
    audit.record("edit", AUDIT_TYPE, entity_id=uuid, entity_label=event.info,
                 details=what() if callable(what) else what, user=user)
    return editor_view(event)


def edit_event(uuid: str, data: dict, user: str) -> dict:
    info = " ".join(_clean(data.get("info"), 300).split())
    if not info:
        raise ExtractionError("The event needs a title.")
    try:
        day = datetime.date.fromisoformat(_clean(data.get("date"), 10)).isoformat()
        level, analysis = int(data.get("threat_level_id")), int(data.get("analysis"))
    except (TypeError, ValueError):
        raise ExtractionError("The date, the threat level or the analysis could not be read.") from None
    if level not in THREAT_LEVELS or analysis not in ANALYSIS:
        raise ExtractionError("Unknown threat level or analysis.")

    def change(misp, event):
        fields = {"info": info, "date": day, "threat_level_id": level, "analysis": analysis}
        if data.get("remove_extends"):
            fields["extends_uuid"] = ""
        _update_event(misp, event, "change the event", **fields)

    return _edit(uuid, user, f"event: {info}, {day}, threat level {THREAT_LEVELS[level]}, "
                             f"analysis {ANALYSIS[analysis]}" + (", extends link removed"
                                                                 if data.get("remove_extends") else ""), change)


def _change_tag(misp, event, state: dict, name: str, remove: bool, local: bool) -> str:
    """Add or remove one tag on the draft, and say what was done, for the audit
    log. A tag MISP allows only as a local one, such as a workflow state, is
    added as local whatever was asked."""
    if name.lower().startswith("tlp:"):
        if remove:
            raise ExtractionError("The event keeps a TLP. Pick a stricter one to change it.")
        level = misp_store._tlp_level(name)
        if level is None:
            raise ExtractionError("Unknown TLP.")
        if misp_store._TLP_RANK[level] < misp_store._TLP_RANK[state["source"]["tlp"]]:
            raise ExtractionError(f"The article is TLP:{state['source']['tlp'].upper()}, so the event "
                                  f"cannot be less strict.")
        misp_store._sync_tlp_tag(misp, event, level)
        return f"TLP:{level.upper()}"
    if remove:
        _untag(misp, event.uuid, name)
        state["hand_tags"] = [t for t in state.get("hand_tags", []) if t != name]
        return f"tag {name} removed"
    how = "added as a local tag" if local else "added"
    if not local and _local_only(misp, name):
        local, how = True, "added as a local tag, the only way MISP allows it"
    _tag(misp, event.uuid, name, local=local)
    state["hand_tags"] = sorted(set(state.get("hand_tags", [])) | {name})
    return f"tag {name} {how}"


def _names_from(data: dict, key: str) -> list:
    raw = data.get(key) if isinstance(data.get(key), list) else []
    return [n for n in dict.fromkeys(" ".join(_clean(n, 255).split()) for n in raw[:50]) if n]


def edit_tag(uuid: str, data: dict, user: str) -> dict:
    """Add or remove a tag, global or local, or apply what a picker of the
    editor has ticked and unticked at once: "names" to add and "drop" to
    remove. zsazsa's own are not the analyst's to change, and the TLP can be
    raised but not lowered below the article's."""
    names = _names_from(data, "names") if "names" in data else _names_from({"n": [data.get("name")]}, "n")
    drop = _names_from(data, "drop")
    remove, local = bool(data.get("remove")), bool(data.get("local"))
    if not names and not drop:
        raise ExtractionError("Give a tag.")
    if any(n.startswith("zsazsa:") for n in names + drop):
        raise ExtractionError("zsazsa's own tags are kept by zsazsa and are not pushed.")
    done = []

    def change(misp, event):
        state = load_state(event)
        for name in names:
            done.append(_change_tag(misp, event, state, name, remove, local))
        for name in drop:
            done.append(_change_tag(misp, event, state, name, True, False))
        event = misp.get_event(event.uuid, pythonify=True)
        # Stored now, so the item keeps its id while a review page is open.
        _take_hand_tags(event, state)
        save_state(misp, event, state)

    return _edit(uuid, user, lambda: "; ".join(done), change)


def _check_value(type_: str, value: str) -> str:
    """The value as MISP holds it: refanged, and checked where zsazsa knows the type."""
    value = indicators.refang(value.strip()) if type_ in indicators.MISP_TYPES else value.strip()
    kind = indicators.MISP_TYPES.get(type_)
    if kind and indicators.parse(kind, value) is None and kind != "domain":
        raise ExtractionError(f"{value} is not a valid {type_}.")
    return value


def _attribute_fields(data: dict) -> dict:
    types = attribute_types()
    type_ = _clean(data.get("type"), 60)
    if type_ not in types:
        raise ExtractionError("Unknown attribute type.")
    category = _clean(data.get("category"), 60) or types[type_]["default"]
    if category not in types[type_]["categories"]:
        raise ExtractionError(f"A {type_} attribute cannot be in the category {category}.")
    try:
        distribution = int(data.get("distribution", 5))
    except (TypeError, ValueError):
        distribution = 5
    if distribution not in DISTRIBUTIONS:
        raise ExtractionError("Unknown distribution. Sharing groups are not offered.")
    return {"type": type_, "category": category, "comment": _clean(data.get("comment"), 1000),
            "to_ids": bool(data.get("to_ids")), "disable_correlation": not data.get("correlation", True),
            "distribution": distribution}


def edit_attribute(uuid: str, data: dict, user: str) -> dict:
    """Add one or more attributes (one value per line), change one, or delete one."""
    attr_uuid = _clean(data.get("uuid"), 40)
    if data.get("delete"):
        def drop(misp, event):
            if attr_uuid not in _attributes(event) or _is_own_attribute(_attributes(event)[attr_uuid]):
                raise ExtractionError("No such attribute.")
            misp_store._delete_attribute(misp, attr_uuid, "delete an attribute")
        return _edit(uuid, user, f"attribute {attr_uuid} deleted", drop)
    fields = _attribute_fields(data)
    values = [v for v in (line.strip() for line in str(data.get("value") or "").splitlines()) if v][:200]
    if not values:
        raise ExtractionError("Give a value.")
    values = [_check_value(fields["type"], v) for v in values]

    def change(misp, event):
        if attr_uuid:
            attr = _attributes(event).get(attr_uuid)
            if attr is None or _is_own_attribute(attr):
                raise ExtractionError("No such attribute.")
            for key, value in {**fields, "value": values[0]}.items():
                setattr(attr, key, value)
            misp_store._check(misp.update_attribute(attr), "change an attribute")
            return
        for value in values:
            attr = MISPAttribute()
            attr.from_dict(**fields, value=value)
            misp_store._check(misp.add_attribute(event.uuid, attr, pythonify=True), f"add {value}")

    what = f"attribute {fields['type']} {values[0]} changed" if attr_uuid else \
        f"{len(values)} {fields['type']} attribute(s) added: {', '.join(values[:5])}"
    return _edit(uuid, user, what + (", to_ids on" if fields["to_ids"] else ""), change)


def edit_attributes(uuid: str, data: dict, user: str) -> dict:
    """Switch to_ids on or off for a selection of attributes, or delete them."""
    wanted = [_clean(u, 40) for u in data.get("uuids") or []][:500]
    action = data.get("action")
    if action not in ("to_ids_on", "to_ids_off", "delete") or not wanted:
        raise ExtractionError("Pick attributes and what to do with them.")

    def change(misp, event):
        attrs = _attributes(event)
        for u in wanted:
            if u not in attrs or _is_own_attribute(attrs[u]):
                continue
            if action == "delete":
                misp_store._delete_attribute(misp, u, "delete an attribute")
            else:
                _set_to_ids(misp, attrs[u], action == "to_ids_on")

    return _edit(uuid, user, f"{len(wanted)} attribute(s): {action.replace('_', ' ')}", change)


def _template_fields(name: str, fields: list) -> list:
    tpl = template(name)
    if tpl is None:
        raise ExtractionError("Unknown object template.")
    allowed = {f["relation"]: f for f in tpl["fields"]}
    clean = []
    for f in fields or []:
        if not isinstance(f, dict):
            continue
        relation, value = _clean(f.get("relation"), 80), _clean(f.get("value"), 4000)
        if relation not in allowed:
            raise ExtractionError(f"A {name} object has no field {relation}.")
        if value:
            clean.append({"uuid": _clean(f.get("uuid"), 40), "relation": relation,
                          "value": _check_value(allowed[relation]["type"], value), "to_ids": bool(f.get("to_ids")),
                          "type": allowed[relation]["type"]})
    if not clean:
        raise ExtractionError("Fill in at least one field.")
    return clean


def edit_object(uuid: str, data: dict, user: str) -> dict:
    """Add an object from a template, change its fields in place, or delete it."""
    obj_uuid = _clean(data.get("uuid"), 40)
    if data.get("delete"):
        def drop(misp, event):
            if obj_uuid not in _objects(event) or _objects(event)[obj_uuid].name == OBJECT:
                raise ExtractionError("No such object.")
            misp_store._check(misp.delete_object(obj_uuid), "delete an object")
        return _edit(uuid, user, f"object {obj_uuid} deleted", drop)

    def change(misp, event):
        if obj_uuid:
            old = _objects(event).get(obj_uuid)
            if old is None or old.name == OBJECT:
                raise ExtractionError("No such object.")
            fields = _template_fields(old.name, data.get("fields"))
            current = {a.uuid: a for a in _live(old.attributes)}
            kept = {f["uuid"] for f in fields
                    if f["uuid"] in current and current[f["uuid"]].object_relation == f["relation"]}
            for gone in current.keys() - kept:
                misp_store._delete_attribute(misp, gone, "delete an object field")
            old.attributes = []
            for f in fields:
                if f["uuid"] in kept:
                    a = current[f["uuid"]]
                    a.value, a.to_ids = f["value"], f["to_ids"]
                    old.attributes.append(a)
                else:
                    old.add_attribute(f["relation"], value=f["value"], type=f["type"], to_ids=f["to_ids"])
            old.comment = _clean(data.get("comment"), 1000)
            misp_store._check(misp.update_object(old), "change an object")
            return
        name = _clean(data.get("template"), 80)
        fields = _template_fields(name, data.get("fields"))
        obj = MISPObject(name, standalone=False)
        obj.comment = _clean(data.get("comment"), 1000)
        for f in fields:
            obj.add_attribute(f["relation"], value=f["value"], to_ids=f["to_ids"])
        misp_store._check(misp.add_object(event.uuid, obj, pythonify=True), f"add a {name} object")

    what = f"object {obj_uuid} changed" if obj_uuid else f"{_clean(data.get('template'), 80)} object added"
    return _edit(uuid, user, what, change)


def edit_reference(uuid: str, data: dict, user: str) -> dict:
    """Add a reference from an object to an object or attribute, or delete one."""
    source, ref_uuid = _clean(data.get("object"), 40), _clean(data.get("reference"), 40)
    rtype, target = _clean(data.get("type"), 60), _clean(data.get("target"), 40)

    def change(misp, event):
        objects = _objects(event)
        if source not in objects or objects[source].name == OBJECT:
            raise ExtractionError("No such object.")
        if data.get("delete"):
            if ref_uuid not in {r.uuid for r in objects[source].references}:
                raise ExtractionError("No such reference.")
            misp_store._check(misp.delete_object_reference(ref_uuid), "delete a reference")
            return
        if rtype not in article_extract.RELATIONSHIPS:
            raise ExtractionError("Use one of MISP's relationship names.")
        if target == source or (target not in objects and target not in _attributes(event)):
            raise ExtractionError("Pick another object or an attribute of this event.")
        ref = MISPObjectReference()
        ref.object_uuid, ref.referenced_uuid, ref.relationship_type = source, target, rtype
        misp_store._check(misp.add_object_reference(ref), "add a reference")

    what = f"reference {ref_uuid} deleted" if data.get("delete") else f"reference {rtype} added"
    return _edit(uuid, user, what, change)


def edit_report(uuid: str, data: dict, user: str) -> dict:
    """Add, change or delete an event report. The original article can be
    deleted, never changed: it is the article as the scraper stored it."""
    report_uuid = _clean(data.get("uuid"), 40)
    name, content = " ".join(_clean(data.get("name"), 200).split()), _clean(data.get("content"), 500_000)

    def change(misp, event):
        reports = _reports(event)
        if (report_uuid or data.get("delete")) and report_uuid not in reports:
            raise ExtractionError("No such report.")
        if data.get("delete"):
            misp_store._check(misp.delete_event_report(reports[report_uuid].id), "delete a report")
            return
        if not name or not content:
            raise ExtractionError("A report needs a name and a text.")
        if report_uuid:
            report = reports[report_uuid]
            if report.name == ORIGINAL_REPORT:
                raise ExtractionError("The original article stays as the scraper stored it.")
            report.name, report.content = name, content
            misp_store._check(misp.update_event_report(report), "change a report")
            return
        if name == ORIGINAL_REPORT:
            raise ExtractionError("That name is the original article's.")
        new = MISPEventReport()
        new.name, new.content, new.distribution = name, content, 5
        misp_store._check(misp.add_event_report(event.id, new, pythonify=True), "add a report")

    what = f"report {report_uuid} deleted" if data.get("delete") else \
        f"report {name} {'changed' if report_uuid else 'added'}"
    return _edit(uuid, user, what, change)


# ── Push ─────────────────────────────────────────────────────────────────────

def push_targets() -> list:
    """The MISP servers of data collection the draft can go to: zsazsa's own,
    the scraper's when it is another, and each other server whose "Allow
    pushing extracted events" is on. Each with its key, for this module only."""
    targets, seen = [], set()
    store = misp_store._webapp_store_server()
    scraper_url = (getattr(config, "MISP_URL", "") or "").rstrip("/") if misp_store.scraper_enabled() else ""
    if store:
        url = store["url"].rstrip("/")
        label = "MISP webapp store, also the MISP scraper" if scraper_url == url else "MISP webapp store"
        targets.append({"id": misp_store.WEBAPP_STORE_ID, "label": label, "url": url, "api_key": store["api_key"],
                        "verify_tls": store["verify_tls"], "own": True, "here": True, "credit": False})
        seen.add(url)
    if scraper_url and scraper_url not in seen and getattr(config, "MISP_KEY", ""):
        targets.append({"id": "scraper", "label": "MISP scraper", "url": scraper_url, "api_key": config.MISP_KEY,
                        "verify_tls": config.MISP_VERIFYCERT, "own": True, "here": False, "credit": False})
        seen.add(scraper_url)
    for s in getattr(config, "MISP_SERVERS", []) or []:
        url = (s.get("url") or "").rstrip("/")
        if s.get("enabled", True) and s.get("allow_push") and misp_store._server_usable(s) and url not in seen:
            targets.append({"id": misp_store._server_id(s), "label": s.get("label") or url, "url": url,
                            "api_key": s["api_key"], "verify_tls": s.get("verify_tls", True), "own": False,
                            "here": False, "credit": bool(s.get("push_credit"))})
            seen.add(url)
    return targets


def push_history(event, state: dict) -> list:
    """The pushes of the draft, the last first, each with the address of the
    event on that server: kept with the push, or for an earlier one made from
    the server's address when it is still a target."""
    urls = {t["id"]: t["url"] for t in push_targets()}
    out = []
    for p in reversed(state.get("pushes", [])):
        url = p.get("url") or (f"{urls[p['target']]}/events/view/{event.uuid}" if p["target"] in urls else "")
        out.append({"label": p["label"], "at": p["at"], "by": p.get("by", ""), "published": p.get("published", False),
                    "record": p.get("record", False), "url": url})
    return out


def sync_extraction_index() -> None:
    """Bring the collection cache's list of extracted articles in line with the
    drafts on zsazsa's MISP, in one search. Where a draft went is read from its
    state only for a draft the list does not have yet, as after a rebuilt
    cache; a push records it there itself."""
    try:
        found = misp_store._misp().search(controller="events", tags=[TAG_RECORD, TAG_PUSHED], excludeLocalTags=False,
                                          pythonify=True)
    except Exception as exc:
        logger.warning("article extraction: could not list the drafts: %s", exc)
        return
    if not isinstance(found, list):
        logger.warning("article extraction: could not list the drafts: %s", found)
        return
    listed = collection_cache.get_extractions()
    rows = []
    for event in found:
        source = misp_store._obj_attr(misp_store._get_obj(event, OBJECT), "source-uuid")
        if not source:
            continue
        had = listed.get(source)
        if had and had["draft"] == event.uuid:
            rows.append({"source_uuid": source, "draft_uuid": event.uuid, "pushed_to": had["pushed_to"],
                         "pushed_url": had["pushed_url"]})
            continue
        try:
            last = (push_history(event, load_state(event)) or [{}])[0]
        except Exception as exc:
            logger.warning("article extraction: could not read the state of %s: %s", event.uuid, exc)
            last = {}
        rows.append({"source_uuid": source, "draft_uuid": event.uuid, "pushed_to": last.get("label", ""),
                     "pushed_url": last.get("url", "")})
    collection_cache.replace_extractions(rows)


def public_targets() -> list:
    return [{k: t[k] for k in ("id", "label", "url", "own", "here", "credit")} for t in push_targets()]


def _target(target_id: str) -> dict:
    target = next((t for t in push_targets() if t["id"] == target_id), None)
    if target is None:
        raise ExtractionError("zsazsa may not push to that server.")
    return target


# What a MISP server that cannot be reached, or refuses the key, raises.
_UNREACHABLE = (pymisp.PyMISPError, requests.RequestException)


def _client(target: dict):
    if target["here"]:
        return misp_store._misp()
    try:
        return pymisp.PyMISP(target["url"], target["api_key"], target["verify_tls"], timeout=misp_store.HTTP_TIMEOUT)
    except _UNREACHABLE as exc:
        logger.warning("article extraction: could not connect to %s: %s", target["label"], exc)
        raise TargetUnreachable(f"{target['label']} did not answer.") from None


_EVENT_KEYS = ("uuid", "info", "date", "threat_level_id", "analysis", "distribution", "extends_uuid")
_ATTRIBUTE_KEYS = ("uuid", "type", "category", "value", "comment", "to_ids", "disable_correlation", "distribution",
                   "object_relation", "first_seen", "last_seen")


def _attribute_dict(a) -> dict:
    d = {k: getattr(a, k, None) for k in _ATTRIBUTE_KEYS}
    d = {k: (v.isoformat() if isinstance(v, (datetime.datetime, datetime.date)) else v)
         for k, v in d.items() if v not in (None, "")}
    tags = [{"name": t.name} for t in getattr(a, "tags", []) or [] if not getattr(t, "local", False)
            and not t.name.startswith("zsazsa:")]
    return {**d, "Tag": tags} if tags else d


def _record_dicts(event) -> list:
    """zsazsa's state and the model's answer as attributes to push, the files
    in them, shared as the event is."""
    out = []
    for a in _attributes(event).values():
        if _is_own_attribute(a):
            d = _attribute_dict(a)
            d["distribution"] = 5
            d["data"] = base64.b64encode(misp_store.fetch_attachment(a.uuid).data.getvalue()).decode("ascii")
            out.append(d)
    return out


def portable(event, distribution, tlp, record: bool = False, credit: bool = False) -> tuple:
    """The draft as it is pushed, as MISP JSON, and its local tags apart:
    without zsazsa's own tags, and without its record and its state unless
    ``record`` asks for them, the reports left to add_event_report.
    ``distribution`` replaces the event's when given, ``tlp`` its TLP tags
    with the one, and ``credit`` adds CREDIT_TAG."""
    tags = [t for t in getattr(event, "tags", []) or [] if not t.name.startswith("zsazsa:")]
    local = [t.name for t in tags if getattr(t, "local", False)]
    glob = [t.name for t in tags if not getattr(t, "local", False)]
    if tlp:
        glob = [n for n in glob if not n.lower().startswith("tlp:")] + [f"tlp:{tlp}"]
    if credit and CREDIT_TAG not in glob:
        glob.append(CREDIT_TAG)
    out = {k: getattr(event, k, None) for k in _EVENT_KEYS}
    out["date"] = str(out["date"] or "")
    out = {k: v for k, v in out.items() if v not in (None, "")}
    if distribution is not None:
        out["distribution"] = distribution
    out["published"] = False
    out["Tag"] = [{"name": n} for n in glob]
    out["Attribute"] = [_attribute_dict(a) for a in _attributes(event).values()
                        if not _is_own_attribute(a)] + (_record_dicts(event) if record else [])
    objects = []
    for o in _objects(event).values():
        if o.name == OBJECT and not record:
            continue
        objects.append({"uuid": o.uuid, "name": o.name, "meta-category": getattr(o, "meta_category", None)
                        or getattr(o, "meta-category", None), "template_uuid": getattr(o, "template_uuid", None),
                        "template_version": getattr(o, "template_version", None), "comment": getattr(o, "comment", "") or "",
                        # zsazsa's record is shared as the event is, as its files are.
                        "distribution": 5 if o.name == OBJECT else _distribution(o),
                        "Attribute": [_attribute_dict(a) for a in _live(o.attributes)],
                        "ObjectReference": [{"uuid": r.uuid, "referenced_uuid": r.referenced_uuid,
                                             "relationship_type": r.relationship_type, "comment": getattr(r, "comment", "") or ""}
                                            for r in _live(o.references)]})
    out["Object"] = objects
    return {"Event": out}, local


def _distribution(element) -> int:
    value = getattr(element, "distribution", None)
    return 5 if value in (None, "") else int(value)


def _to_ids_values(payload: dict) -> list:
    ev = payload["Event"]
    return [a["value"] for a in ev["Attribute"] if a.get("to_ids")] + \
        [a["value"] for o in ev["Object"] for a in o["Attribute"] if a.get("to_ids")]


def _uuids(payload: dict) -> list:
    ev = payload["Event"]
    return [a["uuid"] for a in ev["Attribute"]] + [o["uuid"] for o in ev["Object"]]


def push_check(uuid: str, target_id: str) -> dict:
    """What the push dialog says before the analyst pushes: whether the target
    has the article's event, the warninglists it has the to_ids values on and
    the tags it does not know."""
    event = get_draft(uuid)
    if event is None:
        raise ExtractionError("No such extraction.")
    target = _target(target_id)
    misp = _client(target)
    state = load_state(event)
    payload, local = portable(event, None, None, credit=target["credit"])
    values = _to_ids_values(payload)
    try:
        has_article = bool(misp.event_exists(state["source"]["uuid"]))
        there = bool(misp.event_exists(uuid)) and not target["here"]
        unknown = []
        for name in [t["name"] for t in payload["Event"]["Tag"]] + local:
            found = misp.search_tags(name, strict_tagname=True)
            if not found or (isinstance(found, dict) and "errors" in found):
                unknown.append(name)
    except Exception as exc:
        logger.warning("article extraction: %s did not answer the push check: %s", target["label"], exc)
        raise TargetUnreachable(f"{target['label']} did not answer.") from None
    ev = payload["Event"]
    counts = {"attributes": len(ev["Attribute"]), "objects": len(ev["Object"]),
              "galaxies": sum(t["name"].startswith("misp-galaxy:") for t in ev["Tag"]),
              "references": sum(len(o["ObjectReference"]) for o in ev["Object"]),
              "reports": len(_reports(event)), "to_ids": len(values)}
    return {"target": {k: target[k] for k in ("id", "label", "own", "here")}, "has_article": has_article,
            "counts": counts,
            "pushed_before": there, "warninglists": _warninglist_hits(misp, values), "unknown_tags": unknown,
            "tlp": event_tlp(event), "article_tlp": state["source"]["tlp"],
            "global_tags": [t["name"] for t in payload["Event"]["Tag"]], "local_tags": local,
            "own_tags": sorted(n for n in _tag_names(event) if n.startswith("zsazsa:"))}


def _push_here(misp, event, distribution: int, tlp: str) -> None:
    """On zsazsa's own MISP the draft becomes the event: wider, under its TLP,
    and no longer a draft for the indicator feeds."""
    _update_event(misp, event, "widen the event", distribution=distribution)
    misp_store._sync_tlp_tag(misp, event, tlp)
    _untag(misp, event.uuid, TAG_RECORD)


def _push_there(misp, event, payload: dict, local: list, previous: list, previous_tags: list,
                credit: bool = False) -> None:
    """Add the event to another server, or update it there when it was pushed
    before, with its local tags as local tags and its reports, the article and
    the Diamond Model headed with CREDIT_HEADER when ``credit`` asks for it.

    An update takes off what the push before sent and this one does not: the
    attributes and objects in ``previous`` and the tags in ``previous_tags``.
    MISP itself only adds the tags an edit sends, so a raised TLP would
    otherwise stand beside the old one."""
    if misp.event_exists(event.uuid):
        there = misp_store._check(misp.get_event(event.uuid, pythonify=True), "read the event there")
        misp_store._check(misp.update_event(copy.deepcopy(payload), event_id=there.id), "update the event there")
        gone = set(previous_tags) - {t["name"] for t in payload["Event"]["Tag"]}
        for name in gone & _tag_names(there, local=False):
            _untag(misp, event.uuid, name)
        now = set(_uuids(payload))
        for a in _live(there.attributes):
            if a.uuid in previous and a.uuid not in now:
                misp_store._delete_attribute(misp, a.uuid, "delete an attribute removed since")
        for o in _live(there.objects):
            if o.uuid in previous and o.uuid not in now:
                misp_store._check(misp.delete_object(o.uuid), "delete an object removed since")
        reports_there = {r.uuid: r for r in _live(getattr(there, "event_reports", []))}
    else:
        there = misp_store._check(misp.add_event(copy.deepcopy(payload), pythonify=True), "add the event there")
        reports_there = {}
    for name in local:
        _tag(misp, event.uuid, name, local=True)
    for report in _reports(event).values():
        content = report.content
        if credit and report.name in (ORIGINAL_REPORT, DIAMOND_REPORT):
            content = f"{CREDIT_HEADER}\n\n{content}"
        if report.uuid in reports_there:
            r = reports_there[report.uuid]
            if r.content != content or r.name != report.name:
                r.name, r.content = report.name, content
                misp_store._check(misp.update_event_report(r), "update a report there")
            continue
        new = MISPEventReport()
        new.uuid, new.name, new.content, new.distribution = report.uuid, report.name, content, 5
        misp_store._check(misp.add_event_report(there.id, new, pythonify=True), "add a report there")


def push(uuid: str, data: dict, user: str, may_publish: bool) -> dict:
    """Push the draft to a MISP server of data collection, and publish it
    there when asked and the analyst has MISP's publish permission.

    The event goes out under the TLP it has, set in the editor. Returns what
    the page tells the analyst. Raises ExtractionError when that TLP does not
    allow the target or the distribution.
    """
    target = _target(_clean(data.get("target"), 120))
    with _write_lock:
        event = get_draft(uuid)
        if event is None:
            raise ExtractionError("No such extraction.")
        state = load_state(event)
        tlp = event_tlp(event)
        if tlp in OWN_ONLY_TLP and not target["own"]:
            raise ExtractionError(f"The event is TLP:{tlp.upper()}, which is pushed only to zsazsa's own MISP.")
        try:
            distribution = int(data.get("distribution"))
        except (TypeError, ValueError):
            raise ExtractionError("Pick a distribution.") from None
        if distribution not in (0, 1, 2, 3):
            raise ExtractionError("Pick a distribution. Sharing groups are not offered.")
        if distribution > TLP_MAX_DISTRIBUTION[tlp]:
            raise ExtractionError(f"TLP:{tlp.upper()} allows at most \"{DISTRIBUTIONS[TLP_MAX_DISTRIBUTION[tlp]]}\".")
        publish = bool(data.get("publish")) and may_publish
        # zsazsa's record of how the event was made goes along only when asked:
        # on zsazsa's own MISP it is there already, for the organisation only.
        record = bool(data.get("record")) and not target["here"]
        misp = _client(target)
        payload, local = portable(event, distribution, tlp, record=record, credit=target["credit"])
        last = next((p for p in reversed(state.get("pushes", [])) if p["target"] == target["id"]), {})
        # A push recorded before zsazsa kept the tags it sent had at least its TLP.
        previous_tags = last.get("tags") or ([f"tlp:{last['tlp']}"] if last.get("tlp") else [])
        try:
            if target["here"]:
                _push_here(misp, event, distribution, tlp)
            else:
                _push_there(misp, event, payload, local, last.get("uuids", []), previous_tags, credit=target["credit"])
            published = False
            if publish:
                there = misp_store._check(misp.get_event(uuid, pythonify=True), "read the event there")
                published = misp_store.publish_event(misp, there, f"the extracted event {uuid} on {target['label']}")
        except RuntimeError as exc:
            logger.warning("article extraction %s: the push to %s failed: %s", event.uuid, target["label"], exc)
            raise ExtractionError(f"{target['label']} refused the event. The log says why.") from None
        except _UNREACHABLE as exc:
            logger.warning("article extraction %s: the push to %s failed: %s", event.uuid, target["label"], exc)
            raise TargetUnreachable(f"{target['label']} stopped answering during the push. Push again; "
                                    f"the event there is updated.") from None
        own = misp_store._misp()
        hits = _warninglist_hits(misp, _to_ids_values(payload))
        state.setdefault("pushes", []).append({"target": target["id"], "label": target["label"], "at": _now(),
                                               "by": user, "published": published, "distribution": distribution,
                                               "tlp": tlp, "uuids": _uuids(payload),
                                               "tags": [t["name"] for t in payload["Event"]["Tag"]], "record": record,
                                               "url": f"{target['url']}/events/view/{uuid}"})
        event = own.get_event(uuid, pythonify=True)
        if TAG_REVIEW in _tag_names(event):
            _untag(own, uuid, TAG_REVIEW)
        _tag(own, uuid, TAG_PUSHED, local=True)
        event = own.get_event(uuid, pythonify=True)
        misp_store._sync_object_attributes(own, event, OBJECT, _extraction_object(
            state["source"], state["meta"], last_push=_last_push(state)), "extraction")
        save_state(own, own.get_event(uuid, pythonify=True), state)
    # Data collection shows on the article's row where its event went.
    collection_cache.set_extraction(state["source"]["uuid"], uuid, target["label"], f"{target['url']}/events/view/{uuid}")
    audit.record("push", AUDIT_TYPE, entity_id=uuid, entity_label=event.info,
                 details=f"to {target['label']}, {DISTRIBUTIONS[distribution]}, TLP:{tlp.upper()}"
                         + (", with zsazsa's extraction record" if record else ""), user=user)
    if published:
        audit.record("publish", AUDIT_TYPE, entity_id=uuid, entity_label=event.info,
                     details=f"on {target['label']}", user=user)
    notes = []
    if data.get("publish") and not may_publish:
        notes.append("It is not published: publishing needs the MISP publish permission.")
    elif publish and not published:
        notes.append(misp_store.MISP_NOT_PUBLISHED)
    if hits:
        notes.append("On a warninglist there: " + "; ".join(f"{v} ({', '.join(n)})" for v, n in hits.items()))
    return {"ok": True, "published": published, "target": target["label"], "notes": notes,
            "url": f"{target['url']}/events/view/{uuid}",
            "message": f"Pushed to {target['label']}" + (" and published" if published else ", not published")}
