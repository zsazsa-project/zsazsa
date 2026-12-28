"""The MISP collections of a campaign profile.

Runs against a stand-in for MISP that keeps collections the way 2.5 and 3.0 do.
Pins which server gets what, that everything is in unless it was unticked, that
a TLP:RED campaign stays on zsazsa's own MISP, that an edit never sends the
members, that members others added are left alone, that one refused member does
not hold up the rest, and what the pages say and refuse.

    python -m unittest tests.test_campaign_collections
"""

import hashlib
import re
from unittest import mock

import config
from pymisp import PyMISP

from tests import test_campaigns as base
from webapp import audit, campaign_collections, campaign_sources, campaigns, collection_cache, misp_store
from webapp.campaigns import CampaignError

A, B, C = base.A, base.B, base.C
CLUSTER, OWN_CLUSTER = "c1c1c1c1-1111-4111-8111-c1c1c1c1c1c1", "c2c2c2c2-2222-4222-8222-c2c2c2c2c2c2"
ATTRIBUTE = "d1d1d1d1-1111-4111-8111-d1d1d1d1d1d1"
OWN_TAG = 'misp-galaxy:mitre-attack-pattern="Malicious File - T1204.002"'


def server_misp(version, unreadable=(), role=None):
    """A PyMISP on a server with collections, for the calls zsazsa makes.
    ``unreadable`` are event uuids the key may not see."""
    misp = mock.create_autospec(PyMISP, instance=True)
    misp.misp_instance_version = {"version": version}
    misp.get_user.return_value = {"User": {}, "Role": {"perm_modify": True} if role is None else role}
    misp.collections, misp.calls = {}, []
    old = version.startswith("2.")

    def refuse(message, code=403):
        return {"errors": (code, {"message": message})}

    def element(kind, address, description, value=""):
        misp.made = getattr(misp, "made", 0) + 1
        hashed = kind == "AttributeValue"
        return {"id": str(misp.made), "element_type": kind, "element_uuid": None if hashed else address,
                "element_sha256": address if hashed else None, "element_value": value, "description": description}

    def add(found, kind, address, description, value=""):
        stored = {(e["element_type"], e["element_uuid"] or e["element_sha256"]) for e in found["elements"]}
        if (kind, address) not in stored:
            found["elements"].append(element(kind, address, description, value))

    def call(path, data=None, **_):
        misp.calls.append((path, data))
        if path.startswith("collections/index/uuid:"):
            found = misp.collections.get(path.split(":")[1])
            return [{"Collection": {k: v for k, v in found.items() if k != "elements"}, "Orgc": {},
                     "CollectionElement": list(found["elements"])}] if found else []
        if path == "collections/add":
            misp.collections[data["uuid"]] = {"id": "7", "analysis": "0", "elements": [], **data}
            return {"Collection": data}
        if path.startswith("collections/edit/"):
            if "CollectionElement" in data:
                raise AssertionError("an edit with members drops the ones it does not name")
            misp.collections[path.split("/")[-1]].update(data)
            return {"Collection": data}
        found = next(iter(misp.collections.values()))
        if path.startswith("collections/analysis/") and not old:
            found["analysis"] = str(data["analysis"])
            return {"saved": True}
        if path.startswith("collection_elements/addElementToCollection/") and old:
            kind = path.split("/")[2]
            if set(data["element_uuid"]) & set(unreadable):
                return refuse("Invalid element UUIDs")
            for uuid in data["element_uuid"]:
                add(found, kind, uuid, data["description"])
            return {"saved": True}
        if path.startswith("collection_elements/delete/") and old:
            found["elements"] = [e for e in found["elements"] if e["id"] != path.split("/")[-1]]
            return {"saved": True}
        if path.startswith("collection_elements/addItems/") and not old:
            refused = []
            for at, item in enumerate(data["items"]):
                if item.get("uuid") in unreadable:
                    refused.append({"index": at, "key": item["uuid"], "error": "Not found"})
                elif item["type"] == "Value":
                    digest = hashlib.sha256(item["value"].strip().encode()).hexdigest()
                    add(found, "AttributeValue", digest, data["description"], item["value"])
                else:
                    add(found, item["type"], item["uuid"], data["description"])
            return {"refused": refused}
        if path.startswith("collection_elements/removeItems/") and not old:
            gone = {tuple(i.split(":")) for i in data["items"]}
            found["elements"] = [e for e in found["elements"] if (
                e["element_type"].replace("AttributeValue", "Value"), e["element_uuid"] or e["element_sha256"]) not in gone]
            return {"refused": []}
        raise AssertionError(f"MISP {version} has no {path}")

    misp.direct_call.side_effect = call
    return misp


class CollectionCase(base.PageCase):
    """A campaign with a source on zsazsa's own MISP and one on a partner's."""

    VERSION = "3.0.1"

    def setUp(self):
        super().setUp()
        partner = {"id": "partner", "label": "Partner MISP", "url": "https://partner.example/", "api_key": "k"}
        own = {"id": "news", "label": "Newsletter", "url": "https://MISP.example", "api_key": "k"}
        for patch in (mock.patch.object(config, "MISP_WEBAPP_URL", "https://misp.example/"),
                      mock.patch.object(config, "MISP_SERVERS", [own, partner]),
                      mock.patch.object(misp_store, "_cluster_uuids", {OWN_TAG: OWN_CLUSTER})):
            self.enterContext(patch)
        self.partner, self.own = server_misp(self.VERSION), server_misp("2.5.56")
        # The records are on zsazsa's own MISP too.
        self.misp.direct_call.side_effect = self.own.direct_call.side_effect
        self.misp.misp_instance_version = self.own.misp_instance_version
        self.misp.get_user.return_value = self.own.get_user.return_value
        self.enterContext(mock.patch("webapp.routes.data_collection._misp_for_source",
                                     side_effect=lambda source_id: (self.partner, None)))
        self.synced = {}
        self.recorded.side_effect = self.note
        self.enterContext(mock.patch.object(audit, "for_entity", side_effect=lambda t, i, limit=50: self.synced.get(i, [])))
        self.uuid = self.ready().uuid
        self.campaign_now()

    def note(self, action, entity_type, entity_id=None, entity_label=None, details=None, user=None):
        if entity_type == campaign_collections.ENTITY:
            self.synced[entity_id] = [{"timestamp": "2026-12-20T09:12:00", "user": user, "details": details}]

    def ready(self):
        element = {**base.technique(), "uuid": CLUSTER}
        campaign = self.campaign(
            base.source(A, read_at="2026-12-01 10:00", context=[element]),
            base.source(B, source_id="partner", source_label="Partner MISP", title="Panels", read_at="2026-12-01 10:00",
                        context=[element]))
        collection_cache.set_campaign_indicators(campaign.uuid, A, [base.row("evil.example")])
        collection_cache.set_campaign_indicators(campaign.uuid, B, [
            {**base.row("evil.example", to_ids=True, origin="attribute"), "uuid": ATTRIBUTE}, base.row("Read.example ")])
        campaigns.add_element(campaign.uuid, "technique", "Malicious File - T1204.002", OWN_TAG)
        campaigns.add_element(campaign.uuid, "geography", "Port of Antwerp")
        return campaign

    def campaign_now(self):
        self.now = campaigns.get_campaign(self.uuid)
        self.zsazsa, self.other = campaign_collections.servers(self.now)
        return self.now

    def sync(self, server):
        return campaign_collections.sync(self.uuid, server.key, "ana@example.com")

    def check(self, server):
        self.campaign_now()
        server = next(s for s in campaign_collections.servers(self.now) if s.key == server.key)
        return campaign_collections.check(self.now, server, campaigns.indicators(self.now))

    def choose(self, server, kind, key="", on=False):
        changes = [{"server": server.key, "kind": kind, "key": key, "on": on}]
        return campaigns.change(self.uuid, lambda now: {"collections": campaign_collections.chosen(now, changes)})

    def held(self, misp):
        found = next(iter(misp.collections.values()))
        return {(e["element_type"], e["element_uuid"] or e["element_sha256"]) for e in found["elements"]}

    def states(self, card):
        return {(m["kind"], m["label"]): m["state"] for m in card.result.members}


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class WhichServerHasWhat(CollectionCase):
    def test_two_settings_with_one_address_are_one_server_and_zsazsas_own_comes_first(self):
        self.assertEqual([(s.name, s.numbers) for s in (self.zsazsa, self.other)],
                         [("zsazsa MISP", {1}), ("Partner MISP", {2})])

    def test_a_source_that_left_the_settings_has_no_server(self):
        with mock.patch.object(config, "MISP_SERVERS", []):
            self.assertEqual([s.name for s in campaign_collections.servers(self.now)], ["zsazsa MISP"])

    def test_what_is_on_which_server(self):
        def labels(server):
            return [(m["kind"], m["label"], m["address"]) for m in campaign_collections.members(
                self.now, campaigns.indicators(self.now), server)]

        self.assertEqual(labels(self.zsazsa), [
            ("event", "Story a", f"Event:{A}"),
            ("campaign", f"The campaign itself, {self.now.cp_id}", f"Event:{self.uuid}"),
            ("context", "T1566 Phishing", f"GalaxyCluster:{CLUSTER}"),
            ("context", "T1204.002 Malicious File", f"GalaxyCluster:{OWN_CLUSTER}"),
            ("indicator", "evil[.]example", f"Value:{digest('evil.example')}")])
        self.assertEqual([(kind, address) for kind, _label, address in labels(self.other)], [
            ("event", f"Event:{B}"), ("context", f"GalaxyCluster:{CLUSTER}"),
            ("indicator", f"Attribute:{ATTRIBUTE}"), ("indicator", f"Value:{digest('Read.example')}")])

    def test_everything_is_in_until_it_is_unticked(self):
        self.assertEqual(self.now.collections, {})
        self.choose(self.other, "indicator", "evil.example")
        self.assertEqual(self.campaign_now().collections,
                         {self.other.key: {"all_off": [], "except": ["indicator:evil.example"]}})
        self.assertFalse(campaign_collections.ticked(self.other, "indicator", "evil.example"))
        boxes = campaign_collections.box_states(self.now, campaigns.indicators(self.now), [self.zsazsa, self.other])
        self.assertEqual(boxes["indicator"], {"zsazsa": "on", self.other.key: "some"})
        self.choose(self.other, "indicator", "evil.example", on=True)
        self.assertEqual(self.campaign_now().collections, {})

    def test_all_off_is_one_marker_that_later_ones_can_differ_from(self):
        self.choose(self.other, "indicator", "evil.example")
        self.choose(self.other, "indicator")
        self.choose(self.other, "indicator", "evil.example", on=True)
        self.assertEqual(self.campaign_now().collections,
                         {self.other.key: {"all_off": ["indicator"], "except": ["indicator:evil.example"]}})
        self.assertTrue(campaign_collections.ticked(self.other, "indicator", "evil.example"))
        self.assertFalse(campaign_collections.ticked(self.other, "indicator", "one found later"))

    def test_what_is_not_in_the_campaign_cannot_be_chosen(self):
        for server, kind, key in ((self.other, "event", C), (self.other, "nonsense", ""),
                                  (mock.Mock(key="elsewhere"), "event", A)):
            with self.subTest(kind=kind, key=key), self.assertRaises(CampaignError):
                self.choose(server, kind, key)


class OnMisp3(CollectionCase):
    def test_a_server_whose_sources_all_left_is_emptied_of_what_zsazsa_added(self):
        self.sync(self.other)
        campaigns.remove_sources(self.uuid, [B])
        self.campaign_now()
        self.assertEqual((self.other.name, self.other.numbers), ("Partner MISP", set()))
        self.assertEqual([step[0] for step in self.check(self.other).steps], ["out"] * 4)
        self.assertIn("0 added, 4 taken out", self.sync(self.other))
        self.assertEqual(self.held(self.partner), set())

    def test_a_server_whose_sources_all_left_before_a_sync_is_not_listed(self):
        campaigns.remove_sources(self.uuid, [B])
        self.assertEqual([s.name for s in campaign_collections.servers(campaigns.get_campaign(self.uuid))],
                         ["zsazsa MISP"])

    def test_a_sync_makes_the_collection_and_the_next_finds_nothing_to_do(self):
        self.assertIn("collection made, 4 added", self.sync(self.other))
        made = next(iter(self.partner.collections.values()))
        self.assertEqual((made["type"], made["name"], made["distribution"], made["analysis"]), ("campaign", "ARTEX", 0, "0"))
        self.assertEqual(made["description"], f"Campaign profile {self.now.cp_id} of zsazsa. TLP:GREEN.")
        self.assertEqual(self.held(self.partner), {
            ("Event", B), ("GalaxyCluster", CLUSTER), ("Attribute", ATTRIBUTE), ("AttributeValue", digest("Read.example"))})
        card = self.check(self.other)
        self.assertEqual((card.trouble, card.steps), ("", []))
        self.assertEqual(card.synced["user"], "ana@example.com")

    def test_what_changed_since_is_brought_up_to_date(self):
        self.sync(self.other)
        self.choose(self.other, "event", B)
        campaigns.change(self.uuid, {"title": "ARTEX 2", "analysis": "Completed"})
        campaigns.change(self.uuid, {"left_out_indicators": ["evil.example"]})
        card = self.check(self.other)
        self.assertEqual([step[0] for step in card.steps], ["out", "out", "change", "change"])
        self.assertIn("0 added, 2 taken out", self.sync(self.other))
        made = next(iter(self.partner.collections.values()))
        self.assertEqual((made["name"], made["analysis"]), ("ARTEX 2", "2"))
        self.assertEqual(self.held(self.partner), {("GalaxyCluster", CLUSTER), ("AttributeValue", digest("Read.example"))})

    def test_what_others_put_there_is_listed_and_left_alone(self):
        self.sync(self.other)
        elements = next(iter(self.partner.collections.values()))["elements"]
        elements.append({"id": "90", "element_type": "AttributeValue", "element_uuid": None, "element_value": "theirs",
                         "element_sha256": digest("theirs"), "description": "seen by us"})
        next(e for e in elements if e["element_uuid"] == B)["description"] = "added by hand"
        self.choose(self.other, "event", B)
        card = self.check(self.other)
        self.assertEqual([m["label"] for m in card.result.others], ["theirs"])
        self.assertEqual(self.states(card)["event", "Panels"], "other")
        self.assertEqual(card.steps, [])

    def test_one_refused_member_does_not_hold_up_the_rest(self):
        self.partner = server_misp("3.0.1", unreadable=[B])
        with self.assertLogs("webapp.campaign_collections", "WARNING"):
            message = self.sync(self.other)
        self.assertIn("3 added", message)
        self.assertIn("MISP did not take 1: Panels: Not found", message)


class OnMisp25(CollectionCase):
    VERSION = "2.5.44"

    def test_events_and_clusters_go_in_and_indicators_wait(self):
        self.sync(self.other)
        self.assertEqual(self.held(self.partner), {("Event", B), ("GalaxyCluster", CLUSTER)})
        self.assertIn("Analysis: Initial.", next(iter(self.partner.collections.values()))["description"])
        card = self.check(self.other)
        self.assertEqual({state for (kind, _l), state in self.states(card).items() if kind == "indicator"}, {"wait"})
        self.assertEqual(card.steps, [])
        self.choose(self.other, "context", "technique:T1566")
        self.assertIn("1 taken out", self.sync(self.other))
        self.assertEqual(self.held(self.partner), {("Event", B)})

    def test_the_campaigns_own_event_is_in_the_one_on_zsazsas_misp(self):
        self.sync(self.zsazsa)
        self.assertEqual(self.held(self.own), {("Event", A), ("Event", self.uuid), ("GalaxyCluster", CLUSTER),
                                               ("GalaxyCluster", OWN_CLUSTER)})

    def test_an_event_the_key_cannot_read_does_not_hold_up_the_others(self):
        campaigns.add_sources(self.uuid, [base.source(C, source_id="partner", title="Unseen")])
        self.partner = server_misp("2.5.44", unreadable=[C])
        with self.assertLogs("webapp.campaign_collections", "WARNING"):
            message = self.sync(self.other)
        self.assertIn("2 added", message)
        self.assertIn("Unseen: Invalid element UUIDs", message)
        self.assertEqual(self.held(self.partner), {("Event", B), ("GalaxyCluster", CLUSTER)})

    def test_a_collection_deleted_in_misp_during_the_sync_is_reported(self):
        call = self.partner.direct_call.side_effect

        def deleted_meanwhile(path, data=None, **_):
            if path.startswith("collection_elements/"):
                self.partner.collections.clear()
                return {"errors": (404, {"message": "Invalid collection"})}
            return call(path, data)

        self.partner.direct_call.side_effect = deleted_meanwhile
        with self.assertLogs("webapp.campaign_collections", "WARNING"):
            message = self.sync(self.other)
        self.assertIn("0 added", message)
        self.assertIn("MISP did not take 2: Panels: Invalid collection", message)


class WhatCanBeWrong(CollectionCase):
    def make_red(self):
        campaigns.change(self.uuid, {"tlp": "red"})
        self.campaign_now()

    def test_a_red_campaign_is_only_on_zsazsas_own_misp(self):
        self.make_red()
        with self.assertRaisesRegex(CampaignError, "TLP:RED"):
            self.sync(self.other)
        card = self.check(self.other)
        self.assertEqual(card.trouble, "red")
        self.assertEqual(set(self.states(card).values()), {"stop"})
        self.assertEqual(self.partner.calls, [], "a server that gets nothing is not asked")
        self.sync(self.zsazsa)
        self.assertEqual(len(self.own.collections), 1)

    def test_a_collection_from_before_the_campaign_was_red_is_pointed_out(self):
        self.sync(self.other)
        self.make_red()
        card = self.check(self.other)
        self.assertEqual((card.trouble, card.steps), ("red", []))
        self.assertIsNotNone(card.collection)
        self.assertEqual(self.states(card)["event", "Panels"], "in")
        page = self.page(f"{self.uuid}/profile")
        self.assertIn("Partner MISP has a MISP collection", page.find(id="cp-red-note").get_text())
        self.assertIn("Partner MISP stays", str(page.find("form", action=re.compile("/delete$"))))

    def test_a_server_that_does_not_answer_says_so(self):
        self.partner.direct_call.side_effect = ConnectionError("timed out")
        with self.assertLogs("webapp.campaign_collections", "WARNING"):
            card = self.check(self.other)
        self.assertEqual((card.trouble, card.why), ("down", "timed out"))
        self.assertEqual(set(self.states(card).values()), {"unknown"})

    def test_a_key_that_may_only_read_and_a_collection_that_is_gone(self):
        self.partner = server_misp("3.0.1", role={"perm_modify": False})
        self.assertEqual(self.check(self.other).trouble, "read")
        self.partner = server_misp("3.0.1")
        self.sync(self.other)
        self.partner.collections.clear()
        self.assertEqual(self.check(self.other).trouble, "gone")
        self.assertIn("collection made", self.sync(self.other))

    def test_a_refused_create_is_the_message(self):
        self.partner.direct_call.side_effect = lambda path, data=None, **_: [] if "index" in path else {
            "errors": (403, {"message": "You do not have permission"})}
        with self.assertRaisesRegex(CampaignError, "You do not have permission"):
            self.sync(self.other)
        self.assertEqual(self.synced, {})


class ThePages(CollectionCase):
    def test_every_tab_has_its_boxes(self):
        boxes = self.page(f"{self.uuid}/sources").select("td .cp-box")
        self.assertEqual([(b["data-server"], b["data-key"], b.has_attr("checked")) for b in boxes],
                         [("zsazsa", A, True), (self.other.key, B, True)])
        page = self.page(f"{self.uuid}/evidence")
        self.assertEqual([b["data-key"] for b in page.select(".cp-matrix .cp-box")],
                         ["technique:T1566", "technique:T1566", "technique:T1204.002"])
        self.assertIn("in no galaxy", page.select_one(".cp-matrix").get_text())
        self.assertEqual(len(page.select("#cp-ind-rows td .cp-box")), 3)
        self.assertFalse([b for b in page.select(".cp-box") if b.has_attr("name")], "they are in other forms")

    def test_a_server_with_nothing_of_a_kind_is_in_its_legend_greyed_out(self):
        third = {"id": "third", "label": "Third MISP", "url": "https://third.example/", "api_key": "k"}
        with mock.patch.object(config, "MISP_SERVERS", [*config.MISP_SERVERS, third]):
            campaigns.add_sources(self.uuid, [base.source(C, source_id="third", title="Quiet")])

            def legend(path, place):
                return [(" ".join(label.get_text().split()), label.input.has_attr("data-server"))
                        for label in self.page(f"{self.uuid}/{path}").select(f"{place} .cp-servers label")]

            self.assertEqual(legend("evidence", "#cp-matrix"), [
                ("zsazsa MISP", True), ("Partner MISP", True), ("Third MISP its sources name no element in a galaxy", False)])
            self.assertEqual(legend("sources", ""), [("zsazsa MISP", True), ("Partner MISP", True), ("Third MISP", True)])

    def test_every_field_of_the_collection_has_a_lock(self):
        fields = self.page(f"{self.uuid}/collections").select(".cp-ro")
        self.assertEqual([bool(f.select_one(".fa-lock[title]")) for f in fields], [True] * 4)

    def test_a_choice_is_kept_and_answers_with_the_boxes_for_all(self):
        answer = self.post(f"{self.uuid}/collections/choose", json={"changes": [
            {"server": self.other.key, "kind": "event", "key": B, "on": False}]}).get_json()
        self.assertEqual(answer["boxes"]["event"], {"zsazsa": "on", self.other.key: "off"})
        box = self.page(f"{self.uuid}/sources").select_one(f'.cp-box[data-key="{B}"]')
        self.assertFalse(box.has_attr("checked"))

    def test_a_choice_that_makes_no_sense_is_refused(self):
        for changes in (None, [], ["x"], [{"server": "zsazsa", "kind": "event", "key": A}],
                        [{"server": ["zsazsa"], "kind": {}, "key": A, "on": True}]):
            with self.subTest(changes=changes):
                response = self.post(f"{self.uuid}/collections/choose", json={"changes": changes})
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.campaign_now().collections, {})

    def test_an_approved_campaign_keeps_its_choices_and_can_still_be_synced(self):
        campaigns.change(self.uuid, {"audience": "SOC"})
        campaigns.approve(self.uuid)
        response = self.post(f"{self.uuid}/collections/choose", json={"changes": [
            {"server": self.other.key, "kind": "event", "key": B, "on": False}]})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(all(b.has_attr("disabled") for b in self.page(f"{self.uuid}/sources").select(".cp-box")))
        self.assertIn("collection made", self.sync(self.other))

    def test_the_tab_lists_the_servers_and_each_card_says_how_it_stands(self):
        page = self.page(f"{self.uuid}/collections")
        self.assertEqual([c["data-card"] for c in page.select("[data-card]")], ["zsazsa", self.other.key])
        path = f"{self.uuid}/collections/{self.other.key}"
        card = self.page(path)
        self.assertIn("Not on the server yet", card.get_text())
        self.assertIn("Create collection", card.select_one("[data-cp-sync]").get_text())
        self.assertIn("read[.]example", card.get_text().lower())
        self.sync(self.other)
        card = self.page(path)
        self.assertIn("In sync", card.get_text())
        self.assertFalse(card.select_one("[data-card]").has_attr("data-off"))
        self.assertTrue(card.select_one("[data-cp-sync]").has_attr("disabled"))
        view = "https://partner.example/collections/view/7"
        self.assertEqual([a["href"] for a in card.select('a[target="_blank"]')], [f"{view}#tab-pivot-explorer", view])
        self.sync(self.zsazsa)
        links = self.page(f"{self.uuid}/collections/zsazsa").select('a[target="_blank"]')
        self.assertEqual([a["href"] for a in links], ["https://misp.example/collections/view/7"], "MISP 2.5 has no explorer")

    def test_the_sync_runs_on_a_job_of_its_own_server(self):
        with mock.patch.object(campaign_sources.threading, "Thread") as thread:
            first, again = (self.post(f"{self.uuid}/collections/{self.other.key}/sync").get_json() for _ in range(2))
            own = self.post(f"{self.uuid}/collections/zsazsa/sync").get_json()
        self.assertEqual(first["job"], again["job"])
        self.assertNotEqual(first["job"], own["job"])
        self.assertEqual(thread.call_count, 2)
        self.assertIsNone(campaign_sources.running_job(self.uuid), "it does not hold up the campaign")

    def test_what_is_refused(self):
        self.assertEqual(self.post(f"{self.uuid}/collections/elsewhere/sync").status_code, 404)
        self.assertEqual(self.client.get(f"/products/campaigns/{self.uuid}/collections/elsewhere").status_code, 404)
        self.assertEqual(self.client.get(f"/products/campaigns/{A}/collections").status_code, 404)
        campaigns.change(self.uuid, {"tlp": "red"})
        self.assertEqual(self.post(f"{self.uuid}/collections/{self.other.key}/sync").status_code, 400)
        page = self.page(f"{self.uuid}/collections")
        self.assertIn("only zsazsa MISP gets a collection", page.get_text())
        self.assertTrue(self.page(f"{self.uuid}/sources").select_one(f'.cp-box[data-key="{B}"].stop'))


class AnOlderCache(base.CampaignCase):
    def test_the_indicators_table_gets_its_new_column(self):
        with collection_cache._db() as conn:
            conn.execute("DROP TABLE campaign_indicators")
            conn.execute("CREATE TABLE campaign_indicators (campaign_uuid TEXT, event_uuid TEXT, type TEXT, value TEXT, "
                         "to_ids INTEGER, origin TEXT, comment TEXT, PRIMARY KEY (campaign_uuid, event_uuid, type, value))")
            conn.execute("INSERT INTO campaign_indicators VALUES ('c', 'e', 'domain', 'evil.example', 0, 'article', '')")
        collection_cache.init_db()
        self.assertEqual(collection_cache.get_campaign_indicators("c")[0]["uuid"], "")
