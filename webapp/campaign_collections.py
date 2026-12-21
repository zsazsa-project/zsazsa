"""The MISP collections of a campaign profile: one on each MISP server its
sources are on, as a collection only holds what is on its own server.

Everything that belongs to the campaign goes in, unless an analyst unticks it.
What was unticked is stored with the profile; nothing else is. The uuid of a
collection follows from the campaign and its server, so one that was made is
always found again, and each member zsazsa adds names the campaign as its
reason, which is how its own members are told from those people add in MISP.

MISP 2.5 keeps events and galaxy clusters in a collection. MISP 3 also takes
indicators, as an attribute or as a value, and has a field for the analysis.
PyMISP has no methods for collections, so the calls go through direct_call.
"""

import copy
import hashlib
import logging
from collections import Counter
from types import SimpleNamespace
from uuid import UUID, uuid5

import config
from webapp import (audit, campaign_overview, campaign_sources, campaigns, collection_cache, job_store, misp_session,
                    misp_store)
from webapp.campaigns import CampaignError

logger = logging.getLogger(__name__)

ACTION = "campaign-collection"
ENTITY = "campaign_collection"
OWN = "zsazsa"
# What a member can be, as (kind, label, icon). The profile's own event is one
# of the events. It has the kept indicators once the campaign is approved, which
# is the only way they reach a MISP 2.5 collection.
KINDS = (("event", "Events", "newspaper"), ("context", "Context elements", "table-cells"),
         ("indicator", "Indicators", "fingerprint"))
# The states of compare(), in the order they are listed, as (icon, label).
STATES = {
    "in": ("check", "in the collection"), "add": ("plus", "to add"), "out": ("minus", "to take out"),
    "wait": ("hourglass-half", "waits for MISP 3"), "unread": ("question", "not known in the galaxies"),
    "off": ("ban", "left out"), "stop": ("lock", "not sent, TLP:RED"), "unknown": ("question", "not known"),
    "other": ("user", "added by others in MISP")}

_NAMESPACE = UUID("0d5f1a52-6a0e-4f0b-9c39-5c7c3a7f4d1e")
_COLOURS = 5
# MISP has 191 characters for the name of a collection.
_NAME_CHARS = 190
# MISP 3 takes 2000 members in one call.
_BATCH = 1000
_DISTRIBUTIONS = ("your organisation only", "this community", "connected communities", "all communities",
                  "a sharing group")


# ── Which server has what ────────────────────────────────────────────────────

def _before_misp3(version) -> bool:
    """Off for a server whose version is not known yet."""
    return version.split(".")[0] in ("1", "2")


def servers(campaign) -> list:
    """The MISP servers of a campaign, zsazsa's own first, each with the numbers
    of the sources that are on it. Two sources in the settings with the same
    address are one server. A source that is no longer in the settings has none.
    A server zsazsa made a collection on stays when no source is on it any more."""
    own = misp_store.misp_address(config.MISP_WEBAPP_URL)
    configured = {s["id"]: s for s in collection_cache._build_sources(with_manual=False)}
    versions = collection_cache.get_misp_versions()
    found = {}

    def key_of_server(address):
        return OWN if address == own else hashlib.sha256(address.encode()).hexdigest()[:12]

    def server(url, name, source_id=""):
        address = misp_store.misp_address(url)
        if address not in found:
            key = key_of_server(address)
            stored = campaign.collections.get(key) or {}
            version = versions.get(address, "")
            found[address] = SimpleNamespace(
                key=key, name=name, address=address, url=url.rstrip("/"), own=address == own, source_id=source_id,
                numbers=set(), colour=len(found) % _COLOURS + 1, version=version, old=_before_misp3(version),
                stopped=campaign.tlp == "red" and address != own,
                all_off=set(stored.get("all_off") or []), excepted=set(stored.get("except") or []))
        return found[address]

    server(config.MISP_WEBAPP_URL, "zsazsa MISP")
    for source in campaign.sources:
        if source.source_id.startswith("manual-"):
            server(config.MISP_WEBAPP_URL, "").numbers.add(source.number)
        elif source.source_id in configured:
            src = configured[source.source_id]
            server(src["url"], src["label"], source.source_id).numbers.add(source.number)
    # A server none of the sources is on any more keeps the collection zsazsa
    # made there, so that a sync can still take out what it added.
    for source_id, src in configured.items():
        address = misp_store.misp_address(src["url"])
        if address not in found and audit.for_entity(ENTITY, entity_id(campaign, key_of_server(address)), limit=1):
            server(src["url"], src["label"], source_id)
    return list(found.values())


def ticked(server, kind, key) -> bool:
    """Whether something goes in the collection on this server. Everything
    does, or nothing of its kind when that was switched off, but for the ones
    the analyst chose otherwise."""
    return (kind in server.all_off) == (f"{kind}:{key}" in server.excepted)


def key_of(kind, thing) -> str:
    """What a source, a context element or an indicator is stored under."""
    if kind == "event":
        return thing.event_uuid
    return thing["key"] if kind == "context" else thing["value"].lower()


def on_server(server, kind, thing) -> bool:
    """Whether a thing is on this server, so can be in its collection. A context
    element that is in no galaxy is on none, and neither is an indicator that
    was left out of the campaign."""
    if kind == "event":
        return thing.number in server.numbers
    if kind == "context" and not thing["tag"] or kind == "indicator" and thing["left_out"]:
        return False
    # What an analyst added is in no source, so it belongs to zsazsa's own MISP.
    return bool(server.numbers.intersection(thing["sources"])) or server.own and not thing["sources"]


def slots(found, kind, thing) -> list:
    """A place per server for the box of a thing, None where it is not."""
    key = key_of(kind, thing)
    return [SimpleNamespace(server=s, key=key, ticked=ticked(s, kind, key)) if on_server(s, kind, thing) else None
            for s in found]


def _things(campaign, indicators) -> dict:
    return {"event": campaign.sources, "context": [e for g in campaign_overview.context(campaign).values() for e in g],
            "indicator": indicators}


def box_states(campaign, indicators, found) -> dict:
    """{kind: {server key: "on", "off" or "some"}}, for the box that ticks all
    of a kind at once. A server that has nothing of the kind is not there."""
    states = {}
    for kind, things in _things(campaign, indicators).items():
        for server in found:
            ticks = {ticked(server, kind, key_of(kind, t)) for t in things if on_server(server, kind, t)}
            if ticks:
                states.setdefault(kind, {})[server.key] = "some" if len(ticks) > 1 else "on" if True in ticks else "off"
    return states


def chosen(campaign, changes) -> dict:
    """What the profile stores after ``changes``, each a dict with the server,
    the kind, the key (none for all of the kind) and whether it is on."""
    stored = copy.deepcopy(campaign.collections)
    found = {s.key: s for s in servers(campaign)}
    things = _things(campaign, campaigns.indicators(campaign))
    known = {kind: {key_of(kind, t) for t in things[kind]} for kind in things} | {"campaign": {campaign.uuid}}
    for change in changes:
        server, kind, key = found.get(change["server"]), change["kind"], change["key"]
        if server is None or kind not in known or key and key not in known[kind]:
            raise CampaignError("That is no longer in the campaign. Reload the page.")
        if key:
            if ticked(server, kind, key) != change["on"]:
                server.excepted ^= {f"{kind}:{key}"}
        else:
            server.excepted = {e for e in server.excepted if not e.startswith(f"{kind}:")}
            server.all_off = server.all_off - {kind} if change["on"] else server.all_off | {kind}
        stored[server.key] = {"all_off": sorted(server.all_off), "except": sorted(server.excepted)}
    return {key: value for key, value in stored.items() if value["all_off"] or value["except"]}


# ── What belongs in a collection, and what it holds ──────────────────────────

def collection_uuid(campaign, server) -> str:
    return str(uuid5(_NAMESPACE, f"{campaign.uuid} {OWN if server.own else server.address}"))


def _reason(campaign) -> str:
    return f"zsazsa {campaign.cp_id}"


def _name(campaign) -> str:
    return campaign.title[:_NAME_CHARS].strip()


def description(campaign, old) -> str:
    """What the collection says of itself. MISP 2.5 has no field for the analysis."""
    text = f"Campaign profile {campaign.cp_id} of zsazsa. TLP:{campaign.tlp.upper()}."
    return f"{text} Analysis: {campaign.analysis}." if old else text


def members(campaign, indicators, server) -> list:
    """What of the campaign is on this server, each with the address MISP has
    it under, "" for a galaxy cluster whose uuid was not read yet."""
    found = []

    def add(kind, key, address, label, **more):
        found.append({"kind": kind, "key": key, "address": address, "label": label,
                      "ticked": ticked(server, kind, key), "cites": [], "note": "", **more})

    def cites(thing):
        return [n for n in thing["sources"] if n in server.numbers]

    for source in campaign.sources:
        if on_server(server, "event", source):
            note = ", ".join(dict.fromkeys(filter(None, (source.source_label, source.publisher,
                                                         source.published_date or source.event_date))))
            add("event", source.event_uuid, _address("Event", source.event_uuid), source.title or "No title", note=note,
                cites=[source.number], tlp=source.tlp, source_id=source.source_id)
    if server.own:
        add("campaign", campaign.uuid, _address("Event", campaign.uuid), f"The campaign itself, {campaign.cp_id}",
            tlp=campaign.tlp, note="Has the kept indicators once the campaign is approved")
    for kind, elements in campaign_overview.context(campaign).items():
        for e in elements:
            if on_server(server, "context", e):
                cluster = next((e["clusters"][n] for n in cites(e) if n in e["clusters"]), "") \
                    or campaign_sources.cluster_uuid(kind, e["tag"])
                add("context", e["key"], _address("GalaxyCluster", cluster) if cluster else "",
                    f"{e['code']} {e['name']}".strip(), group=campaign_overview.KIND_LABELS[kind], cites=cites(e))
    for i in indicators:
        if on_server(server, "indicator", i):
            attribute = next((i["attributes"][n] for n in cites(i) if n in i["attributes"]), "")
            address = _address("Attribute", attribute) if attribute else _address("Value", _digest(i["value"]))
            add("indicator", i["value"].lower(), address, i["shown"], value=i["value"], type=i["type"],
                note=i["comment"], cites=cites(i))
    return found


def _address(kind, uuid) -> str:
    """What a member is told apart by: its type and uuid, or the hash of a value."""
    return f"{kind}:{uuid.lower()}"


def _digest(value) -> str:
    return hashlib.sha256(value.strip().encode()).hexdigest()


def read_collection(misp, uuid) -> dict | None:
    """The collection with its members, or None when MISP has none with this
    uuid that the key can see. Asked as a list, as MISP answers for one that is
    not there with an error, which PyMISP puts in the log."""
    answer = misp.direct_call(f"collections/index/uuid:{uuid}")
    if not isinstance(answer, list):
        raise CampaignError(f"MISP did not list its collections: {_refusal(answer) or 'no list came back'}")
    for row in answer:
        if row["Collection"]["uuid"].lower() == uuid:
            return {**row["Collection"], "elements": row.get("CollectionElement") or []}
    return None


def _refusal(answer) -> str:
    """Why MISP refused a call, in its own words, or "" when it did not."""
    if not isinstance(answer, dict) or not answer.get("errors"):
        return ""
    errors = answer["errors"]
    if isinstance(errors, tuple):  # PyMISP gives (HTTP status, what MISP answered)
        errors = errors[1]
    if isinstance(errors, dict):
        errors = errors.get("errors") or errors.get("message") or errors
    return str(errors)[:300]


def _by_address(collection) -> dict:
    """The elements of a collection, as read_collection() gives it."""
    found = {}
    for element in (collection or {}).get("elements", []):
        # MISP lists a value by its hash, and has another name for it than addItems takes.
        kind = "Value" if element["element_type"] == "AttributeValue" else element["element_type"]
        found[_address(kind, element.get("element_uuid") or element.get("element_sha256") or "")] = element
    return found


def compare(campaign, server, found, collection) -> SimpleNamespace:
    """What is in the collection and what should be.

    Each member of ``found`` gets a state: "in" the collection, to "add", to
    take "out", "off" when it was unticked, "wait" for an indicator on MISP 2.5,
    "unread" for a cluster whose uuid is not known, "stop" for a TLP:RED
    campaign and "other" for one that people put there and the analyst unticked.
    ``gone`` are the elements zsazsa added that are no longer in the campaign,
    ``others`` those people added, and ``changes`` what it says of itself that
    differs, as (field, sentence).
    """
    held = _by_address(collection)
    ours = {a for a, e in held.items() if (e.get("description") or "") == _reason(campaign)}
    addresses = {m["address"] for m in found}
    for member in found:
        inside = member["address"] in held
        if server.stopped:
            member["state"] = "in" if inside else "stop"
        elif not member["ticked"]:
            member["state"] = ("out" if member["address"] in ours else "other") if inside else "off"
        elif inside:
            member["state"] = "in"
        elif not member["address"]:
            member["state"] = "unread"
        else:
            member["state"] = "wait" if server.old and member["kind"] == "indicator" else "add"
    strangers = [(a, e) for a, e in held.items() if a not in addresses]
    return SimpleNamespace(
        members=found,
        gone=[] if server.stopped else [_stranger(a, e) for a, e in strangers if a in ours],
        others=[_stranger(a, e) for a, e in strangers if a not in ours],
        changes=_field_changes(campaign, server, collection) if collection and not server.stopped else [])


def _stranger(address, element) -> dict:
    """A member that is not in the campaign, named by what MISP says of it."""
    kind, _, key = address.partition(":")
    label = element.get("element_value")
    if kind == "Event":
        row = next(iter(collection_cache.get_events_by_uuids([key])), None)
        label = row and row["info"]
    elif kind == "GalaxyCluster":
        label = campaign_sources.cluster_name(key)
    what = "Galaxy cluster" if kind == "GalaxyCluster" else kind
    return {"address": address, "label": label or f"{what} {key}", "cites": [], "note": what if label else "",
            "kind": {"Event": "event", "GalaxyCluster": "context"}.get(kind, "indicator")}


def _field_changes(campaign, server, collection) -> list:
    """What the collection says of the campaign that is not so any more."""
    changes = []
    if (collection.get("name") or "").strip() != _name(campaign):
        changes.append(("name", f"The name is “{collection.get('name') or ''}” in MISP"))
    if (collection.get("description") or "").strip() != description(campaign, server.old):
        changes.append(("description", "The description is no longer up to date"))
    level = campaigns.ANALYSIS.index(campaign.analysis)
    if not server.old and int(collection.get("analysis") or 0) != level:
        stored = campaigns.ANALYSIS[int(collection.get("analysis") or 0)]
        changes.append(("analysis", f"The analysis is {stored} in MISP and {campaign.analysis} here"))
    return changes


def inventory(result) -> list:
    """What compare() found, per kind: every record with its state, the ones in
    the collection first, how many of the campaign are in, and how many there
    are of each state."""
    order, found = list(STATES), []
    for kind, label, icon in KINDS:
        kinds = ("event", "campaign") if kind == "event" else (kind,)
        rows = [m for m in result.members if m["kind"] in kinds]
        total = len(rows)
        rows += [{**m, "state": "out"} for m in result.gone if m["kind"] == kind]
        rows += [{**m, "state": "other"} for m in result.others if m["kind"] == kind]
        rows.sort(key=lambda m: order.index(m["state"]))
        counts = Counter(m["state"] for m in rows)
        found.append({"kind": kind, "label": label, "icon": icon, "rows": rows, "total": total,
                      "inside": counts["in"], "counts": [(state, counts[state]) for state in STATES if counts[state]]})
    return found


def steps(result) -> list:
    """What a sync will do, as (what, label, why)."""
    return ([("add", m["label"], "") for m in result.members if m["state"] == "add"]
            + [("out", m["label"], "not ticked any more") for m in result.members if m["state"] == "out"]
            + [("out", m["label"], "no longer in the campaign") for m in result.gone]
            + [("change", sentence, "") for _field, sentence in result.changes])


# ── Asking a server ──────────────────────────────────────────────────────────

def _connect(server):
    """The MISP of a server, with its version noted. Raises when it does not answer."""
    from webapp.routes.data_collection import _misp_for_source

    if server.own:
        misp = misp_store._misp()
    else:
        misp, why = _misp_for_source(server.source_id)
        if misp is None:
            raise CampaignError(why)
    server.version = misp_store.note_misp_version(server.address, misp) or server.version
    server.old = _before_misp3(server.version)
    return misp


def entity_id(campaign, key) -> str:
    return f"{campaign.uuid} {key}"


def last_synced(campaign, server):
    """The audit entry of the last time zsazsa wrote to the collection, or None."""
    return next(iter(audit.for_entity(ENTITY, entity_id(campaign, server.key), limit=1)), None)


def made_on(campaign, found) -> list:
    """The servers zsazsa made a collection on."""
    return [s for s in found if last_synced(campaign, s)]


def running_sync(campaign, server):
    """The job making or syncing the collection on a server, if there is one."""
    return job_store.in_flight_for(entity_id(campaign, server.key), ACTION)


def check(campaign, server, indicators) -> SimpleNamespace:
    """How the collection on a server stands. ``trouble`` is "down" with a
    reason when MISP does not answer, "gone" when a collection zsazsa made is
    not there, "read" when the key may not change it, and "red" when the TLP
    keeps the campaign off this server."""
    synced = last_synced(campaign, server)
    trouble, why, collection = "red" if server.stopped else "", "", None
    # A server that gets nothing, and never did, is not asked.
    if synced or not server.stopped:
        try:
            misp = _connect(server)
            collection = read_collection(misp, collection_uuid(campaign, server))
            if not server.stopped:
                trouble = "read" if not _may_modify(misp) else "gone" if collection is None and synced else ""
        except Exception as exc:
            logger.warning("campaigns: could not ask %s for the collection of %s: %s", server.name, campaign.cp_id,
                           exc)
            trouble, why = "down", str(exc)[:300]
    result = compare(campaign, server, members(campaign, indicators, server), collection)
    if trouble == "down":
        for member in result.members:
            member["state"] = "unknown"
    shared = int((collection or {}).get("distribution") or 0)
    return SimpleNamespace(server=server, trouble=trouble, why=why, synced=synced, result=result,
                           collection=collection, steps=steps(result) if collection else [],
                           inventory=inventory(result),
                           shared=_DISTRIBUTIONS[shared] if shared < len(_DISTRIBUTIONS) else "",
                           url=f"{server.url}/collections/view/{collection['id']}" if collection else "")


def _may_modify(misp) -> bool:
    me = misp_store._check(misp.get_user("me"), "read the user of the API key")
    role = me.get("Role") or {}
    return misp_session._role_grants(role, "perm_modify") and not misp_store.key_is_read_only(
        role, misp.misp_instance_version)


# ── Create and sync ──────────────────────────────────────────────────────────

def sync(campaign_uuid, server_key, user, log=lambda message: None) -> str:
    """Make the collection of a campaign on a server, or bring it up to date.

    The server is asked again first, so what is done is what is needed now.
    When MISP refuses some of the members, the others still go in and the
    answer says why. Distribution is left as it is, and a collection is never
    deleted.
    """
    campaign = campaigns.get_campaign(campaign_uuid)
    server = campaign and next((s for s in servers(campaign) if s.key == server_key), None)
    if server is None:
        raise CampaignError("This campaign no longer has sources on that MISP server.")
    if server.stopped:
        raise CampaignError(f"{campaign.cp_id} is TLP:RED, so it gets no collection outside zsazsa MISP.")
    log(f"Asking {server.name}")
    misp, uuid = _connect(server), collection_uuid(campaign, server)
    found = members(campaign, campaigns.indicators(campaign), server)

    def record(action, details):
        audit.record(action, ENTITY, entity_id=entity_id(campaign, server.key), entity_label=campaign.cp_id,
                     details=f"{server.name}: {details}", user=user)

    collection = read_collection(misp, uuid)
    made = collection is None
    if made:
        _write(misp, "collections/add", {"uuid": uuid, "name": _name(campaign), "type": "campaign",
                                         "description": description(campaign, server.old), "distribution": 0})
        record("create", "collection made")
        collection = read_collection(misp, uuid)
        if collection is None:
            raise CampaignError(f"{server.name} made the collection but does not show it.")
    todo = compare(campaign, server, found, collection)
    _update_fields(misp, campaign, server, uuid, {field for field, _sentence in todo.changes})
    drop = [m["address"] for m in todo.members if m["state"] == "out"] + [m["address"] for m in todo.gone]
    new = [m for m in todo.members if m["state"] == "add"]
    log(f"{server.name}: {len(new)} to add, {len(drop)} to take out")
    take_out, put_in = (_remove_old, _add_old) if server.old else (_remove, _add)
    refused = take_out(misp, collection, drop) + put_in(misp, collection, new, _reason(campaign))

    held = _by_address(read_collection(misp, uuid))
    added = sum(m["address"] in held for m in new)
    gone = sum(address not in held for address in drop)
    record("update", f"{added} added, {gone} taken out")
    message = f"{server.name}: {'collection made, ' if made else ''}{added} added, {gone} taken out."
    left = len(new) - added + len(drop) - gone
    if left:
        logger.warning("campaigns: %s refused %s changes to the collection of %s: %s", server.name, left,
                       campaign.cp_id, "; ".join(refused)[:1000])
        message += f" MISP did not take {left}: {refused[0] if refused else 'it gave no reason'}"
    return message


def _write(misp, path, data):
    answer = misp.direct_call(path, data)
    why = _refusal(answer)
    if why:
        raise CampaignError(f"MISP did not take the change: {why}")
    return answer


def _update_fields(misp, campaign, server, uuid, fields) -> None:
    """Bring what the collection says of itself up to date."""
    if fields & {"name", "description"}:
        # Never with the members: MISP then drops every one that is not named.
        _write(misp, f"collections/edit/{uuid}", {"name": _name(campaign),
                                                  "description": description(campaign, server.old)})
    if "analysis" in fields:
        _write(misp, f"collections/analysis/{uuid}", {"analysis": campaigns.ANALYSIS.index(campaign.analysis)})


def _batches(rows):
    return (rows[start:start + _BATCH] for start in range(0, len(rows), _BATCH))


def _add(misp, collection, new, reason) -> list:
    """Add members on MISP 3, and return why it refused the ones it did."""
    def item(member):
        kind, _, uuid = member["address"].partition(":")
        return {"type": kind, "value": member["value"]} if kind == "Value" else {"type": kind, "uuid": uuid}

    refused = []
    for batch in _batches(new):
        answer = _write(misp, f"collection_elements/addItems/{collection['uuid']}",
                        {"items": [item(m) for m in batch], "description": reason})
        refused += [f"{batch[r['index']]['label']}: {r['error']}" for r in answer.get("refused") or []]
    return refused


def _remove(misp, collection, addresses) -> list:
    refused = []
    for batch in _batches(addresses):
        answer = _write(misp, f"collection_elements/removeItems/{collection['uuid']}", {"items": batch})
        refused += [r["error"] for r in answer.get("refused") or []]
    return refused


def _add_old(misp, collection, new, reason) -> list:
    """Add members on MISP 2.5, where one the key cannot read has all that go
    with it refused, and older releases only add the first. So those that are
    not in after the first try go one by one."""
    def add(kind, uuids):
        return misp.direct_call(f"collection_elements/addElementToCollection/{kind}/{uuids[0]}", {
            "collection_id": collection["id"], "element_uuid": uuids, "description": reason})

    if not new:
        return []
    by_kind = {}
    for member in new:
        kind, _, uuid = member["address"].partition(":")
        by_kind.setdefault(kind, []).append(uuid)
    for kind, uuids in by_kind.items():
        add(kind, uuids)
    held = _by_address(read_collection(misp, collection["uuid"]))
    refused = []
    for member in new:
        if member["address"] not in held:
            kind, _, uuid = member["address"].partition(":")
            why = _refusal(add(kind, [uuid]))
            if why:
                refused.append(f"{member['label']}: {why}")
    return refused


def _remove_old(misp, collection, addresses) -> list:
    held = _by_address(collection)
    answers = [misp.direct_call(f"collection_elements/delete/{held[address]['id']}", {}) for address in addresses]
    return [why for why in map(_refusal, answers) if why]


def start(campaign, server) -> dict:
    """Make or sync the collection on one server on a background job. Each
    server has its own, so a slow one does not hold up the others."""
    user = misp_session.current_user_email()
    return campaign_sources.start(
        ACTION, campaign, lambda log: sync(campaign.uuid, server.key, user, log),
        f"the MISP collection on {server.name}", entity=entity_id(campaign, server.key))
