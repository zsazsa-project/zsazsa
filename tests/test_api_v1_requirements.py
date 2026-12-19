"""The PIRs and GIRs in the API: that a caller can do what their pages do,
under the same rules.

A new requirement is Pending and needs its question or topic and an
intelligence level. A PIR leaves Pending through triage only, and a rejected
one is not changed. What a field refers to has to exist: a stakeholder, an
active GIR, a source, a product type, a value of a MISP galaxy. Scope items
follow the scope lists, and a change that leaves the scope alone does not write
them again. It also pins that the OpenAPI description says what the code does.

The store runs for real against an autospec of PyMISP that keeps the events in
a dict, so what a call returns is what was stored.

    python -m unittest tests.test_api_v1_requirements
"""

import itertools
import json
import os
import re
import unittest
import uuid
from types import SimpleNamespace
from unittest import mock

import requests
from mcp.server.mcpserver.exceptions import ToolError
from pymisp import MISPEvent

import config
from mcp_server import access, server
from notifier import dispatcher
from tests.test_api_v1 import TECHNIQUES, Api
from webapp import audit, collection_cache, misp_store, notify_jobs
from webapp.models import GIR_STATUSES, INTEL_LEVELS, MOSCOW_PRIORITIES, PIR_STATUSES, REVIEW_CYCLES, TIME_SENSITIVITIES
from webapp.routes import api_v1, api_v1_requirements, requirements

OWNER = "aaaaaaaa-0000-4000-8000-000000000001"
READER = "aaaaaaaa-0000-4000-8000-000000000002"
UNKNOWN = "bbbbbbbb-0000-4000-8000-000000000001"
PIR = {"question": "Who targets the grid?", "intel_level": ["Strategic"]}
GIR = {"topic": "Ransomware", "intel_level": ["Operational"]}
REAL_ZSAZSA_EVENT = misp_store._zsazsa_event


class Requirements(Api):
    def setUp(self):
        super().setUp()
        self.events = {}
        self.ids_given = itertools.count(100)
        stakeholders = [SimpleNamespace(uuid=OWNER, name="Grid CISO", role="CISO / Leadership", organization="Grid"),
                        SimpleNamespace(uuid=READER, name="SOC lead", role="SOC", organization="Grid")]
        for patcher in (
            mock.patch.object(misp_store, "_zsazsa_event", REAL_ZSAZSA_EVENT),
            mock.patch.object(config, "PRODUCT_TYPES", ["Daily threat briefing", "Flash intel alert"]),
            mock.patch.object(misp_store, "list_stakeholders", side_effect=lambda strict=False: list(stakeholders)),
            mock.patch.object(misp_store, "collection_source_groups", return_value={"scraper": ["misp-scraper"]}),
            mock.patch.object(misp_store, "galaxy_geography", return_value=["Belgium", "France"]),
            mock.patch.object(misp_store, "galaxy_sectors",
                              return_value=["Energy", "Bank", "Government, Administration"]),
            mock.patch.object(misp_store, "galaxy_threat_actors", return_value=["APT28", "Sandworm"]),
            mock.patch.object(misp_store, "_galaxy_tag_map", return_value={}),
            mock.patch.object(misp_store, "next_sequence_value", side_effect=self.next_number),
            mock.patch.object(misp_store, "_search_all", side_effect=self.search),
            mock.patch.object(dispatcher, "send_pir_intake"),
            mock.patch.object(requirements._matching, "invalidate_cache"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def next_number(self, prefix, highest):
        return highest + 1

    def search(self, misp, strict=False, tags=(), **_):
        return [e for e in self.events.values() if set(tags) & {t.name for t in e.tags}]

    def client_for(self, url, key, ssl, timeout):
        """A MISP that keeps what it is sent, as far as the store uses it."""
        misp = super().client_for(url, key, ssl, timeout)

        def add_event(event, **_):
            event.uuid, event.id = str(uuid.uuid4()), len(self.events) + 1
            event.date = "2026-12-19"
            self.events[event.uuid] = event
            return event

        def stored(event):
            ref = getattr(event, "uuid", event)
            return self.events.get(str(ref)) or next((e for e in self.events.values() if str(e.id) == str(ref)), None)

        def add_object(event, obj, **_):
            for attribute in obj.attributes:
                attribute.uuid = str(uuid.uuid4())
            obj.id = 7
            stored(event).Object.append(obj)
            return obj

        def add_attribute(event, attribute, **_):
            return stored(event).add_attribute(**{**attribute, "uuid": str(uuid.uuid4()), "id": next(self.ids_given)})

        def update_object(obj, **_):
            for event in self.events.values():
                event.Object = [obj if o.uuid == obj.uuid else o for o in event.Object]
            obj.id = 7
            return obj

        def delete_attribute(ref, **_):
            for event in self.events.values():
                event.attributes = [a for a in event.attributes if ref not in (a.uuid, a.id)]
                for obj in event.Object:
                    obj.Attribute = [a for a in obj.attributes if a.uuid != ref]
            return {"message": "Attribute deleted."}

        misp.add_event.side_effect = add_event
        misp.get_event.side_effect = lambda ref, **_: stored(ref) or {"errors": (404, {"message": "Invalid event"})}
        misp.add_object.side_effect = add_object
        misp.update_object.side_effect = update_object
        misp.add_attribute.side_effect = add_attribute
        misp.delete_attribute.side_effect = delete_attribute
        misp.delete_event.side_effect = lambda ref: self.events.pop(str(ref)) and {"message": "Event deleted."}
        misp.update_event.return_value = {}
        misp.tag.side_effect = lambda event, tag, **_: stored(event).add_tag(tag) and {}
        return misp

    def api(self, method, path, body=None, key="caller-key", **query):
        return self.client.open(f"/api/v1{path}", method=method, headers={"Authorization": key}, json=body,
                                query_string=query)

    def made(self, kind="pir", **fields):
        reply = self.api("POST", f"/{kind}s", {**(PIR if kind == "pir" else GIR), **fields})
        self.assertEqual(reply.status_code, 201, reply.get_data(as_text=True))
        return reply.get_json()

    def stored_as(self, kind="pir", **fields):
        """A requirement with a status or intake the API does not give a new one."""
        event = MISPEvent()
        event.uuid, event.id, event.date = str(uuid.uuid4()), len(self.events) + 1, "2026-12-01"
        build = misp_store._pir_obj if kind == "pir" else misp_store._gir_obj
        label = f"{kind.upper()}-{event.id:03d}"
        event.info = f"[zsazsa:{kind}] {label}"
        obj = build({f"{kind}_id": label, **(PIR if kind == "pir" else GIR), **fields})
        obj.id = 7
        event.Object.append(obj)
        event.add_tag(config.TAG_PIR if kind == "pir" else config.TAG_GIR)
        self.events[event.uuid] = event
        return event.uuid


class Creating(Requirements):
    def test_a_pir_has_every_field_of_the_form(self):
        gir = self.stored_as("gir", status="Active")
        fields = {
            "question": "Who targets the grid?", "context": "After the outage.", "linked_gir_uuids": [gir],
            "intel_level": ["Strategic", "Tactical"], "owner_uuid": OWNER, "decision_supported": "Budget",
            "decision_maker": ["CISO"], "consequence": ["Outage"], "deadline": "Q1", "priority_justification": "Why",
            "sub_questions": [{"text": "How?", "assigned_to": "Ann", "due_date": "2027-01-15"}],
            "priority": "Could have", "time_sensitivity": "Ongoing", "geographic_scope": ["belgium"],
            "time_frame": "12 months", "threat_types": ["Ransomware"], "threat_actors": ["APT28"],
            "sectors": ["Energy"], "out_of_scope": ["Webinar"], "technology": ["SCADA"], "vendor": ["Siemens"],
            "incident": ["INC-1"], "campaign": ["Night Dragon"], "mitre_attack_techniques": ["T1190"],
            "collection_sources": ["misp-scraper"], "output_format": ["Daily threat briefing"],
            "distribution": [READER], "next_review": "2027-03-01",
        }
        self.assertEqual(set(fields) | {"owner_name"}, set(api_v1_requirements._FIELDS["pir"]))
        pir = self.made(**fields)
        expected = {**fields, "geographic_scope": ["Belgium"],
                    "mitre_attack_techniques": ["Exploit Public-Facing Application - T1190"],
                    "owner_name": "Grid CISO", "owner_role": "CISO / Leadership", "status": "Pending",
                    "intake_status": "submitted", "pir_id": "PIR-001", "creator": "rulezet@example.org"}
        self.assertEqual({name: pir[name] for name in expected}, expected)
        self.assertEqual({(i["category"], i["value"]) for i in pir["scope_items"]},
                         {("Geography", "Belgium"), ("Sector", "Energy"), ("Threat Actor", "APT28"),
                          ("Threat Type", "Ransomware"), ("Technology", "SCADA"), ("Vendor", "Siemens"),
                          ("Incident", "INC-1"), ("Campaign", "Night Dragon")})

    def test_a_gir_is_pending_with_the_defaults_of_the_form(self):
        gir = self.made("gir", description="All of it", threat_types=["Ransomware", "ransomware"])
        self.assertEqual((gir["gir_id"], gir["status"], gir["review_cycle"], gir["threat_types"]),
                         ("GIR-001", "Pending", "Quarterly", ["Ransomware"]))
        pir = self.made()
        self.assertEqual((pir["priority"], pir["time_sensitivity"]), ("Should have", "Standard (<1 month)"))

    def test_the_write_is_the_callers_and_is_audited_and_matched(self):
        reply = self.api("POST", "/pirs", PIR)
        self.assertEqual({key for key, _ in self.clients}, {"caller-key"})
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["user"], entry["action"], entry["entity_type"], entry["entity_label"], entry["details"]),
                         ("rulezet@example.org", "create", "pir", "PIR-001", "api"))
        requirements._matching.invalidate_cache.assert_called()
        self.assertEqual(self.api("GET", reply.headers["Location"].removeprefix("/api/v1")).status_code, 200)

    def test_the_question_or_topic_and_an_intelligence_level_are_required(self):
        for path, body, name in (("/pirs", {"intel_level": ["Strategic"]}, "question"),
                                 ("/pirs", {**PIR, "question": " "}, "question"),
                                 ("/pirs", {"question": "Who?"}, "intel_level"),
                                 ("/pirs", {**PIR, "intel_level": []}, "intel_level"),
                                 ("/girs", {"intel_level": ["Strategic"]}, "topic"),
                                 ("/girs", {"topic": "Ransomware"}, "intel_level")):
            with self.subTest(path=path, body=body):
                self.assertError(self.api("POST", path, body), 422, name)
        self.assertEqual(self.events, {})

    def test_a_value_that_is_not_valid_is_refused_and_named(self):
        retired = self.stored_as("gir", status="Retired")
        for field, value in {
            "intel_level": ["Cosmic"], "priority": "Urgent", "time_sensitivity": "", "owner_uuid": UNKNOWN,
            "distribution": ["SOC lead"], "linked_gir_uuids": [retired], "collection_sources": ["Nowhere"],
            "output_format": ["Novel"], "geographic_scope": ["Atlantis"], "sectors": ["Alchemy"],
            "threat_actors": ["Nobody"], "mitre_attack_techniques": ["T9999"], "next_review": "19-12-2026",
            "sub_questions": [{"text": "x", "due_date": "soon"}], "threat_types": ["a|b"], "vendor": "Siemens",
            "question": None, "status": "Active", "pir_id": "PIR-900", "resolution_note": "Done",
            "colour": "red", "decision_supported": "a\nb", "owner_name": "a\nb", "deadline": "a\nb",
            "time_frame": "a\nb",
        }.items():
            with self.subTest(field):
                self.assertError(self.api("POST", "/pirs", {**PIR, field: value}), 422, field)
        for value in (["How?"], [{"assigned_to": "Ann"}], [{"text": "x", "by": "Ann"}], [{"text": " "}], [{"text": "a\nb"}], "How?"):
            with self.subTest(value):
                self.assertError(self.api("POST", "/pirs", {**PIR, "sub_questions": value}), 422, "sub_questions")
        self.assertError(self.api("POST", "/girs", {**GIR, "topic": "a\nb"}), 422, "topic")
        self.assertEqual(list(self.events), [retired])

    def test_an_owner_is_a_stakeholder_or_a_name(self):
        self.assertError(self.api("POST", "/pirs", {**PIR, "owner_uuid": OWNER, "owner_name": "Ann"}), 422, "not both")
        pir = self.made(owner_name="Ann, analyst")
        self.assertEqual((pir["owner_uuid"], pir["owner_name"]), ("", "Ann, analyst"))

    def test_a_galaxy_misp_cannot_give_is_not_blamed_on_the_caller(self):
        with mock.patch.object(misp_store, "galaxy_sectors", return_value=[]):
            self.assertError(self.api("POST", "/girs", {**GIR, "sectors": ["Energy"]}), 503, "sectors")

    def test_a_key_that_cannot_write_is_refused(self):
        uuid_ = self.stored_as()
        for method, path, body in (("POST", "/pirs", PIR), ("POST", "/girs", GIR), ("PATCH", f"/pirs/{uuid_}", {}),
                                   ("DELETE", f"/pirs/{uuid_}", None),
                                   ("POST", f"/pirs/{uuid_}/triage", {"decision": "approved"}),
                                   ("POST", f"/pirs/{uuid_}/scope-items", {"category": "Vendor", "value": "x"}),
                                   ("DELETE", f"/pirs/{uuid_}/scope-items/{UNKNOWN}", None),
                                   ("POST", f"/pirs/{uuid_}/notification", {})):
            with self.subTest(method=method, path=path):
                self.assertError(self.api(method, path, body, key="reader-key"), 403, "perm_tagger")
        self.assertEqual(self.api("GET", f"/pirs/{uuid_}", key="reader-key").status_code, 200)

    def test_a_write_misp_refuses_is_a_502(self):
        with mock.patch.object(misp_store, "create_gir", side_effect=RuntimeError("add GIR object: no")):
            self.assertError(self.api("POST", "/girs", GIR), 502, "add GIR object")


class Changing(Requirements):
    def test_only_what_is_given_changes(self):
        pir = self.made(threat_types=["Ransomware"], owner_uuid=OWNER, context="Kept")
        items = pir["scope_items"]
        changed = self.api("PATCH", f"/pirs/{pir['uuid']}", {"priority": "Must have", "resolution_note": "Done",
                                                             "triage_checklist": ["clear_question"]}).get_json()
        self.assertEqual(changed, {**pir, "priority": "Must have", "resolution_note": "Done",
                                   "triage_checklist": ["clear_question"]})
        self.assertEqual(changed["scope_items"], items, "the scope items were written again")

    def test_a_scope_list_replaces_its_scope_items(self):
        pir = self.made(threat_types=["Ransomware"], vendor=["Siemens"])
        changed = self.api("PATCH", f"/pirs/{pir['uuid']}", {"threat_types": ["Espionage"], "vendor": []}).get_json()
        self.assertEqual([(i["category"], i["value"]) for i in changed["scope_items"]], [("Threat Type", "Espionage")])
        self.assertEqual(changed["vendor"], [])

    def test_a_scope_item_missing_from_its_scope_list_outlives_a_change_of_another(self):
        """Older records can have one, and writing the scope items again took it away."""
        uuid_ = self.stored_as(threat_actors=["APT28"])
        self.events[uuid_].add_attribute("text", "Threat Actor|Sandworm", comment=misp_store._FP_COMMENT,
                                         uuid=str(uuid.uuid4()), id=next(self.ids_given))
        changed = self.api("PATCH", f"/pirs/{uuid_}", {"vendor": ["Siemens"]}).get_json()
        self.assertEqual((changed["threat_actors"], changed["vendor"]), (["APT28", "Sandworm"], ["Siemens"]))
        self.assertEqual({i["value"] for i in changed["scope_items"]}, {"APT28", "Sandworm", "Siemens"})

    def test_a_field_is_cleared_with_an_empty_value(self):
        pir = self.made(owner_uuid=OWNER, distribution=[READER], next_review="2027-03-01")
        changed = self.api("PATCH", f"/pirs/{pir['uuid']}",
                           {"owner_uuid": "", "distribution": [], "next_review": ""}).get_json()
        self.assertEqual((changed["owner_uuid"], changed["owner_name"], changed["owner_role"], changed["distribution"],
                          changed["next_review"]), ("", "", "", [], ""))

    def test_a_value_the_requirement_already_has_is_accepted(self):
        gir = self.stored_as("gir", status="Retired")
        uuid_ = self.stored_as(linked_gir_uuids=[gir], collection_sources=["Old source"], sectors=["Own sector"],
                               output_format=["Old product"])
        reply = self.api("PATCH", f"/pirs/{uuid_}", {
            "linked_gir_uuids": [gir], "collection_sources": ["Old source", "misp-scraper"],
            "sectors": ["own sector", "Energy"], "output_format": ["Old product"]})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        self.assertEqual(reply.get_json()["sectors"], ["Own sector", "Energy"])

    def test_a_required_field_cannot_be_emptied(self):
        uuid_ = self.stored_as()
        for body in ({"question": ""}, {"intel_level": []}):
            with self.subTest(body):
                self.assertError(self.api("PATCH", f"/pirs/{uuid_}", body), 422, next(iter(body)))

    def test_a_pir_leaves_pending_through_triage_only(self):
        pending = self.stored_as()
        self.assertError(self.api("PATCH", f"/pirs/{pending}", {"status": "Active"}), 409, "Triage this PIR")
        self.assertEqual(self.api("PATCH", f"/pirs/{pending}", {"status": "Pending"}).status_code, 200)
        active = self.stored_as(status="Active", intake_status="approved")
        self.assertError(self.api("PATCH", f"/pirs/{active}", {"status": "Pending"}), 409, "back to Pending")
        moved = self.api("PATCH", f"/pirs/{active}", {"status": "Implemented"}).get_json()
        self.assertEqual((moved["status"], moved["intake_status"]), ("Implemented", "approved"))

    def test_a_gir_takes_any_of_its_statuses(self):
        uuid_ = self.stored_as("gir", status="Pending")
        for status in ("Active", "Retired", "Pending"):
            self.assertEqual(self.api("PATCH", f"/girs/{uuid_}", {"status": status}).get_json()["status"], status)

    def test_a_rejected_pir_is_not_changed(self):
        uuid_ = self.stored_as(intake_status="rejected")
        self.assertError(self.api("PATCH", f"/pirs/{uuid_}", {"priority": "Must have"}), 409, "rejected")
        self.assertError(self.api("POST", f"/pirs/{uuid_}/scope-items", {"category": "Vendor", "value": "x"}), 409)

    def test_an_empty_change_writes_nothing(self):
        uuid_ = self.stored_as()
        self.assertEqual(self.api("PATCH", f"/pirs/{uuid_}", {}).status_code, 200)
        self.assertEqual(audit.get_logs(), [])

    def test_one_type_is_not_the_other(self):
        for path in (f"/girs/{self.stored_as()}", f"/pirs/{self.stored_as('gir')}", f"/pirs/{UNKNOWN}", "/pirs/7"):
            with self.subTest(path):
                for method, body in (("GET", None), ("PATCH", {}), ("DELETE", None)):
                    self.assertError(self.api(method, path, body), 404)
        self.assertEqual(len(self.events), 2)

    def test_it_is_deleted(self):
        for kind in ("pir", "gir"):
            uuid_ = self.stored_as(kind)
            self.assertEqual(self.api("DELETE", f"/{kind}s/{uuid_}").status_code, 204)
            self.assertNotIn(uuid_, self.events)
            self.assertEqual((audit.get_logs(limit=1)[0]["action"], audit.get_logs(limit=1)[0]["entity_type"]),
                             ("delete", kind))


class ScopeItems(Requirements):
    def test_an_item_is_added_and_removed_with_its_scope_list(self):
        uuid_ = self.stored_as("gir")
        added = self.api("POST", f"/girs/{uuid_}/scope-items", {"category": "Geography", "value": "belgium"})
        self.assertEqual(added.status_code, 201, added.get_data(as_text=True))
        item = added.get_json()["scope_items"][0]
        self.assertEqual((item["category"], item["value"], added.get_json()["geographic_scope"]),
                         ("Geography", "Belgium", ["Belgium"]))
        again = self.api("POST", f"/girs/{uuid_}/scope-items", {"category": "Geography", "value": "Belgium"})
        self.assertError(again, 409, "already")
        self.assertEqual(self.api("DELETE", f"/girs/{uuid_}/scope-items/{item['uuid']}").status_code, 204)
        left = self.api("GET", f"/girs/{uuid_}").get_json()
        self.assertEqual((left["scope_items"], left["geographic_scope"]), ([], []))
        self.assertError(self.api("DELETE", f"/girs/{uuid_}/scope-items/{item['uuid']}"), 404, "scope item")

    def test_an_item_needs_a_category_and_a_valid_value(self):
        uuid_ = self.stored_as()
        for body in ({"category": "Vendor"}, {"value": "x"}, {"category": "Colour", "value": "x"},
                     {"category": "Vendor", "value": ""}, {"category": "Sector", "value": "Alchemy"}):
            with self.subTest(body):
                self.assertError(self.api("POST", f"/pirs/{uuid_}/scope-items", body), 422)

    def test_the_matches_are_those_of_the_scope_preview(self):
        uuid_ = self.stored_as(threat_types=["Ransomware"])
        match = {"uuid": UNKNOWN, "id": 1, "source_id": "scraper", "info": "Ransomware", "date": "2026-12-18",
                 "tlp": "green", "matched_terms": ["Ransomware"], "score": 1}
        with mock.patch.object(misp_store, "preview_scope_matches", return_value=[match]) as preview:
            body = self.api("GET", f"/pirs/{uuid_}/scope-matches", timeframe="48h").get_json()
            self.assertError(self.api("GET", f"/pirs/{uuid_}/scope-matches", timeframe="1y"), 422, "timeframe")
        preview.assert_called_once_with(["Ransomware"], timeframe_hours=48)
        self.assertEqual((body["matches"], body["total"]), ([match], 1))


class Triage(Requirements):
    def triage(self, uuid_, **body):
        return self.api("POST", f"/pirs/{uuid_}/triage", body)

    def test_an_approval_makes_the_pir_active_and_tells_its_stakeholders(self):
        uuid_ = self.stored_as(owner_uuid=OWNER, distribution=[READER])
        pir = self.triage(uuid_, decision="approved", triage_checklist=["clear_question"]).get_json()
        self.assertEqual((pir["status"], pir["intake_status"], pir["decision_by"], pir["triage_checklist"]),
                         ("Active", "approved", "rulezet@example.org", ["clear_question"]))
        self.assertEqual([s.uuid for s in dispatcher.send_pir_intake.call_args.args[3]], [OWNER, READER])
        self.assertEqual((audit.get_logs(limit=1)[0]["action"], audit.get_logs(limit=1)[0]["details"]),
                         ("triage", "api"))
        self.assertError(self.triage(uuid_, decision="rejected", reason="No"), 409, "already been triaged")

    def test_a_rejection_needs_a_reason_and_is_listed_as_rejected(self):
        uuid_ = self.stored_as()
        self.assertError(self.triage(uuid_, decision="rejected"), 422, "reason")
        self.assertEqual(self.triage(uuid_, decision="rejected", reason="Out of scope").get_json()["status"], "Rejected")
        self.assertError(self.triage(uuid_, decision="approved"), 409)

    def test_a_merge_needs_another_pir_that_can_take_it(self):
        uuid_, target, rejected = self.stored_as(), self.stored_as(), self.stored_as(intake_status="rejected")
        for linked in (uuid_, rejected, UNKNOWN, ""):
            with self.subTest(linked):
                self.assertError(self.triage(uuid_, decision="merged", linked_pir_uuid=linked), 422, "merge into")
        pir = self.triage(uuid_, decision="merged", linked_pir_uuid=target).get_json()
        self.assertEqual((pir["status"], pir["linked_pir_uuid"]), ("Retired", target))

    def test_a_decision_or_an_answer_it_does_not_know_is_refused(self):
        uuid_ = self.stored_as()
        for body in ({}, {"decision": "triaged"}, {"decision": "approved", "triage_checklist": ["made_up"]}):
            with self.subTest(body):
                self.assertError(self.api("POST", f"/pirs/{uuid_}/triage", body), 422)


class Listing(Requirements):
    def ids(self, path, **query):
        reply = self.api("GET", path, **query)
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        return [r.get("pir_id") or r["gir_id"] for r in reply.get_json()[path.strip("/")]]

    def test_pirs_filter_and_sort_as_on_their_page(self):
        self.stored_as(priority="Must have", question="B?")
        self.stored_as(status="Active", intake_status="approved", intel_level=["Tactical"], question="A?")
        self.stored_as(intake_status="rejected", question="C?")
        for query, expected in (({}, ["PIR-001", "PIR-002"]), ({"rejected": "1"}, ["PIR-001", "PIR-002", "PIR-003"]),
                                ({"status": "Rejected"}, ["PIR-003"]), ({"status": "Active"}, ["PIR-002"]),
                                ({"priority": "Must have"}, ["PIR-001"]), ({"intel_level": "Tactical"}, ["PIR-002"]),
                                ({"sort": "text"}, ["PIR-002", "PIR-001"]),
                                ({"sort": "id", "dir": "desc"}, ["PIR-002", "PIR-001"]),
                                ({"limit": "1", "page": "2"}, ["PIR-002"])):
            with self.subTest(query):
                self.assertEqual(self.ids("/pirs", **query), expected)

    def test_girs_filter_as_on_their_page(self):
        self.stored_as("gir", status="Active", review_cycle="Weekly")
        self.stored_as("gir", status="Retired")
        for query, expected in (({}, ["GIR-001"]), ({"retired": "1"}, ["GIR-001", "GIR-002"]),
                                ({"status": "Retired"}, ["GIR-002"]), ({"review_cycle": "Weekly"}, ["GIR-001"]),
                                ({"intel_level": "Strategic"}, [])):
            with self.subTest(query):
                self.assertEqual(self.ids("/girs", **query), expected)

    def test_a_filter_it_cannot_match_and_a_search_misp_failed_are_not_an_empty_list(self):
        self.assertError(self.api("GET", "/pirs", status="active"), 422, "status")
        misp_store._search_all.side_effect = RuntimeError("MISP search page 1 failed")
        with self.assertLogs("webapp.routes.api_v1", "WARNING"):
            self.assertError(self.api("GET", "/girs"), 503, "girs")

    def test_the_options_are_those_of_the_forms(self):
        options = self.api("GET", "/requirements/options", key="reader-key").get_json()
        self.assertEqual((options["priorities"], options["output_formats"], options["collection_sources"]),
                         (MOSCOW_PRIORITIES, ["Daily threat briefing", "Flash intel alert"], ["misp-scraper"]))
        self.assertIn({"uuid": OWNER, "name": "Grid CISO", "role": "CISO / Leadership", "organization": "Grid"},
                      options["stakeholders"])

    def test_the_scope_values_are_searched(self):
        found = self.api("GET", "/requirements/scope-values", field="threat_actors", search="sand").get_json()
        self.assertEqual((found["values"], found["total"]), (["Sandworm"], 1))
        self.assertEqual(self.api("GET", "/requirements/scope-values", field="mitre_attack_techniques")
                         .get_json()["values"], TECHNIQUES)
        for query in ({}, {"field": "vendor"}):
            self.assertError(self.api("GET", "/requirements/scope-values", **query), 422, "field")


class Notifying(Requirements):
    def setUp(self):
        super().setUp()
        self.describe = self.enterContext(mock.patch.object(
            dispatcher, "describe_delivery", side_effect=lambda recipients: {
                "recipients": len(recipients), "recipient_names": [s.name for s in recipients],
                "channel_types": ["email"], "channels_by_type": {"email": 1}}))
        self.start = self.enterContext(mock.patch.object(notify_jobs, "start_preview"))

    def test_it_is_previewed_and_sent_to_the_distribution(self):
        uuid_ = self.stored_as(distribution=[READER])
        preview = self.api("GET", f"/pirs/{uuid_}/notification").get_json()
        self.assertEqual(preview["recipient_names"], ["SOC lead"])
        self.assertIn("Who targets the grid?", preview["markdown"])
        self.start.assert_not_called()
        with mock.patch.object(dispatcher, "send_pir_preview") as send:
            sent = self.api("POST", f"/pirs/{uuid_}/notification", {"markdown": "Read this."})
        self.assertEqual((sent.status_code, sent.get_json()["markdown"]), (202, "Read this."))
        self.assertEqual(self.start.call_args.kwargs["user"], "rulezet@example.org")
        self.start.call_args.args[2]()
        self.assertEqual(send.call_args.kwargs["markdown"], "Read this.")

    def test_nobody_to_notify_is_refused(self):
        self.assertError(self.api("POST", f"/girs/{self.stored_as('gir')}/notification", {}), 409, "GIR-001")
        self.start.assert_not_called()


class Markdown(Requirements):
    """Out in the format of the page's export, and back in from that or from
    something written by hand."""

    def imported(self, kind, text, status=201, **body):
        reply = self.api("POST", f"/{kind}s/markdown", {"markdown": text, **body})
        self.assertEqual(reply.status_code, status, reply.get_data(as_text=True))
        return reply.get_json()["requirements"]

    def exported(self, path, **query):
        reply = self.api("GET", path, key="reader-key", **query)
        self.assertEqual((reply.status_code, reply.mimetype), (200, "text/markdown"))
        return reply.get_data(as_text=True)

    def test_an_export_comes_back_in_with_every_field(self):
        common = {
            "owner_uuid": OWNER, "deadline": "End of Q1", "priority_justification": "Board asked.\n\nTwice.",
            "sub_questions": [{"text": "How (and why)?", "assigned_to": "Ann", "due_date": "2027-01-15"},
                              {"text": "Who?", "assigned_to": "", "due_date": ""}],
            "geographic_scope": ["Belgium", "France"], "sectors": ["Government, Administration", "Energy"],
            "threat_actors": ["APT28"], "threat_types": ["Ransomware", 'The "big" ones'], "technology": ["SCADA"],
            "vendor": ["Siemens"], "incident": ["INC-1"], "campaign": ["Night Dragon"],
            "mitre_attack_techniques": ["T1190"], "out_of_scope": ["Webinar"], "collection_sources": ["misp-scraper"],
            "output_format": ["Daily threat briefing", "Flash intel alert"], "distribution": [READER, OWNER],
            "next_review": "2027-03-01", "intel_level": ["Strategic", "Tactical"],
        }
        gir = self.stored_as("gir", status="Active", topic="Ransomware, in general")
        for kind, fields in (("pir", {**common, "question": "Who targets the grid?", "context": "One.\n\n- Two",
                                      "linked_gir_uuids": [gir], "decision_supported": "Budget: more or less",
                                      "decision_maker": ["Ann, CISO", "CFO"], "consequence": ["Outage"],
                                      "priority": "Could have", "time_sensitivity": "Ongoing",
                                      "time_frame": "Past year"}),
                             ("gir", {**common, "topic": "Grid threats", "description": "All.\n\nOf it.",
                                      "review_cycle": "Weekly"})):
            with self.subTest(kind):
                self.assertEqual(set(fields) | {"owner_name"}, set(api_v1_requirements._FIELDS[kind]))
                before = self.made(kind, **fields)
                text = self.exported(f"/{kind}s/{before['uuid']}/markdown")
                self.api("DELETE", f"/{kind}s/{before['uuid']}")
                answer, = self.imported(kind, text)
                self.assertEqual((answer["result"], answer["notes"]), ("created", []))
                after = self.api("GET", f"/{kind}s/{answer['uuid']}").get_json()
                for new in ("uuid", f"{kind}_id", "created_at", "misp_url", "scope_items"):
                    before.pop(new), after.pop(new)
                self.assertEqual(after, before)

    def test_the_export_has_what_the_filters_let_through_and_is_audited(self):
        self.stored_as(question="Shown?")
        self.stored_as(question="Rejected?", intake_status="rejected")
        self.assertNotIn("Rejected?", self.exported("/pirs/markdown"))
        self.assertIn("Rejected?", self.exported("/pirs/markdown", rejected="1"))
        self.assertEqual((audit.get_logs(limit=1)[0]["action"], audit.get_logs(limit=1)[0]["entity_type"]),
                         ("export", "pirs"))

    def test_a_text_by_hand_is_read_with_names_and_loose_words(self):
        answer, = self.imported("pir", """
Which new ransomware gangs target Belgium?

Level: operational and tactical
Priority: must
Owner: grid ciso
Countries: belgium
Sectors: Energy, Alchemy
Updates via: threat briefings and flash alerts; nothing else
Distribution: SOC lead, Nobody
Status: Active
Colour: red
""")
        fields = answer["fields"]
        self.assertEqual((fields["question"], fields["intel_level"], fields["priority"], fields["owner_uuid"],
                          fields["geographic_scope"], fields["sectors"], fields["distribution"]),
                         ("Which new ransomware gangs target Belgium?", ["Operational", "Tactical"], "Must have", OWNER,
                          ["Belgium"], ["Energy"], [READER]))
        for left_out in ("Alchemy", "Nobody", "Active", "Colour", "nothing else"):
            self.assertTrue(any(left_out in note for note in answer["notes"]), (left_out, answer["notes"]))
        self.assertEqual(self.api("GET", f"/pirs/{answer['uuid']}").get_json()["status"], "Pending")

    def test_nothing_is_created_when_one_of_them_is_incomplete(self):
        text = "## PIR-1\nQuestion: A?\nLevel: Tactical\n\n## PIR-2\nQuestion: B?\n"
        self.assertError(self.api("POST", "/pirs/markdown", {"markdown": text}), 422, "PIR 2 in the text (B?)")
        for body in ({}, {"markdown": " "}, {"markdown": "# PIRs"}, {"markdown": text, "dry_run": "yes"},
                     {"markdown": "Level: Tactical"},
                     {"markdown": "## GIR-001: Ransomware\nLevel: Tactical"}):
            with self.subTest(body):
                self.assertError(self.api("POST", "/pirs/markdown", body), 422)
        self.assertError(self.api("POST", "/girs/markdown", {"markdown": text}, key="reader-key"), 403)
        self.assertEqual(self.events, {})

    def test_a_dry_run_creates_nothing_and_one_there_already_is_skipped(self):
        uuid_ = self.stored_as("gir", topic="Ransomware")
        text = "## GIR-7: ransomware\nLevel: Tactical\n\n## GIR-8: Espionage\nLevel: Strategic\n\n## Espionage\nLevel: Tactical"
        self.assertEqual([r["result"] for r in self.imported("gir", text, 200, dry_run=True)], ["exists", "read", "read"])
        self.assertEqual(list(self.events), [uuid_])
        first, second, third = self.imported("gir", text)
        self.assertEqual((first["result"], first["uuid"], first["id"]), ("exists", uuid_, "GIR-001"))
        self.assertEqual((second["result"], third["result"], third["uuid"]), ("created", "exists", second["uuid"]))
        self.assertEqual({r["result"] for r in self.imported("gir", text, 200)}, {"exists"})

    def test_a_refusal_halfway_names_what_was_created(self):
        with mock.patch.object(misp_store, "create_gir", side_effect=[UNKNOWN, RuntimeError("add GIR object: no")]):
            reply = self.api("POST", "/girs/markdown", {"markdown": "## A\nLevel: Tactical\n## B\nLevel: Tactical"})
        self.assertError(reply, 502, "It did take")

    def test_a_question_of_two_lines_from_the_page_is_known_again(self):
        """A browser sends its line breaks as \\r\\n, and an import of the export made the PIR twice."""
        uuid_ = self.stored_as(question="Who targets\r\nthe grid? ")
        answer, = self.imported("pir", self.exported(f"/pirs/{uuid_}/markdown"), 200)
        self.assertEqual((answer["result"], answer["uuid"]), ("exists", uuid_))

    def test_a_level_it_does_not_know_is_noted(self):
        answer, = self.imported("pir", "Who?\n\nLevel: tactical, cosmic", 200, dry_run=True)
        self.assertEqual((answer["fields"]["intel_level"], len(answer["notes"])), (["Tactical"], 1))
        self.assertIn("cosmic", answer["notes"][0])

    def test_a_name_two_stakeholders_have_is_left_out(self):
        twins = [SimpleNamespace(uuid=u, name="Ann", role="SOC", organization="Grid") for u in (OWNER, READER)]
        with mock.patch.object(misp_store, "list_stakeholders", side_effect=lambda strict=False: twins):
            answer, = self.imported("pir", "Who?\n\nLevel: Tactical\nDistribution: Ann", 200, dry_run=True)
        self.assertEqual(answer["fields"]["distribution"], [])
        self.assertIn("more than one", answer["notes"][0])

    def test_a_related_gir_goes_by_its_topic_and_not_by_the_id_of_another_zsazsa(self):
        gir = self.stored_as("gir", status="Active", topic="Espionage")
        for line, expected in (("GIR-001", [gir]), ("GIR-044: espionage", [gir]), ("GIR-001: Ransomware", [])):
            with self.subTest(line):
                answer, = self.imported("pir", f"Who?\n\nLevel: Tactical\nRelated GIRs:\n- {line}", 200, dry_run=True)
                self.assertEqual(answer["fields"]["linked_gir_uuids"], expected)


class ThroughTheMcpServer(Requirements):
    """The requirement tools of the MCP server, with its HTTP call handed to the API."""

    def setUp(self):
        super().setUp()
        for patcher in (
            mock.patch.object(access.importlib, "reload"),
            mock.patch.multiple(config, create=True, MCP_ENABLED=True, MCP_MAX_TLP="amber", PORT=5000,
                                SSL_ENABLED=False),
            mock.patch.dict(os.environ, {access.AUTHKEY_ENV: "caller-key"}),
            mock.patch.object(requests.Session, "request", side_effect=self.forward),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def forward(self, method, url, json, headers, params, **_):
        self.assertTrue(url.startswith("http://127.0.0.1:5000/api/v1/"), url)
        answer = self.client.open(url.removeprefix("http://127.0.0.1:5000"), method=method, headers=headers, json=json,
                                  query_string=params)
        reply = requests.Response()
        reply.status_code, reply._content = answer.status_code, answer.get_data()
        reply.headers["Content-Type"] = answer.content_type
        return reply

    def test_a_requirement_is_made_changed_and_deleted_as_the_caller(self):
        gir = server.create_gir({"topic": "Major developments", "intel_level": ["Strategic"]})
        self.assertEqual((gir["gir_id"], gir["status"]), ("GIR-001", "Pending"))
        server.update_gir(gir["uuid"], {"status": "Active"})
        pir = server.create_pir({"question": "Who is active?", "intel_level": ["Tactical"],
                                 "linked_gir_uuids": [gir["uuid"]], "threat_types": ["Ransomware"]})
        self.assertEqual(server.triage_pir(pir["uuid"], "approved")["status"], "Active")
        self.assertEqual(server.update_pir(pir["uuid"], {"priority": "Could have"})["priority"], "Could have")
        self.assertEqual(server.list_requirements("pir", status="Active")["total"], 1)
        self.assertEqual(server.get_requirement("pir", pir["uuid"])["threat_types"], ["Ransomware"])
        self.assertEqual(server.delete_requirement("pir", pir["uuid"]), {"done": True})
        self.assertEqual(list(self.events), [gir["uuid"]])
        entries = audit.get_logs(limit=50)
        self.assertEqual({e["user"] for e in entries}, {"rulezet@example.org"})
        self.assertLessEqual({("mcp-create-pir", "mcp"), ("create", "pir"), ("mcp-delete-requirement", "mcp"),
                              ("delete", "pir")}, {(e["action"], e["entity_type"]) for e in entries})

    def test_a_pir_asked_for_in_a_sentence(self):
        """"Create a PIR that tracks new ransomware gangs targeting Belgium in the critical infrastructure. Send
        the updates via threat briefings and flash alerts", as a model fills it in."""
        with mock.patch.multiple(config, create=True, ANALYSER_FLASH_INTEL=False, ANALYSER_DAILY_BRIEFING=True,
                                 ANALYSER_ALERT_MIN_PRIORITY="Should have"):
            self.assertEqual(server.requirement_options()["analyser"],
                             {"makes_alerts": False, "makes_briefings": True, "alert_min_priority": "Should have"})
        self.assertEqual(server.find_scope_values("sectors", "energy")["values"], ["Energy"])
        pir = server.create_pir({
            "question": "Which new ransomware gangs target critical infrastructure in Belgium?",
            "intel_level": ["Operational"], "threat_types": ["Ransomware"], "geographic_scope": ["Belgium"],
            "sectors": ["Energy"], "output_format": ["threat briefings", "flash alerts"]})
        self.assertEqual((pir["output_format"], pir["priority"], pir["status"]),
                         (["Daily threat briefing", "Flash intel alert"], "Should have", "Pending"))

    def test_markdown_goes_out_and_comes_in(self):
        made, = server.import_requirements("gir", "## GIR: Ransomware\nLevel: Tactical")["requirements"]
        self.assertEqual(made["result"], "created")
        details = json.loads(next(e for e in audit.get_logs() if e["action"] == "mcp-import-requirements")["details"])
        self.assertEqual(details["results"], 1)
        for uuid_ in ("", made["uuid"]):
            self.assertIn("## GIR-001: Ransomware", server.export_requirements("gir", uuid_)["markdown"])

    def test_the_client_is_told_why_the_api_refuses(self):
        with self.assertRaisesRegex(ToolError, "intel_level is required"):
            server.create_pir({"question": "Who?"})
        with mock.patch.dict(os.environ, {access.AUTHKEY_ENV: "reader-key"}), \
             self.assertRaisesRegex(ToolError, "perm_tagger"):
            server.create_pir(PIR)
        self.assertEqual(self.events, {})

    def test_the_closed_ones_are_listed_when_asked_for(self):
        self.stored_as("gir", status="Retired")
        self.assertEqual(server.list_requirements("gir")["total"], 0)
        self.assertEqual(server.list_requirements("gir", include_closed=True)["total"], 1)

    def test_the_tools_take_the_fields_of_the_api(self):
        for kind, new, changes in (("pir", server.NewPir, server.PirChanges), ("gir", server.NewGir, server.GirChanges)):
            fields = api_v1_requirements._FIELDS[kind]
            self.assertEqual(set(new.__annotations__), set(fields))
            self.assertEqual(set(changes.__annotations__),
                             {*fields, *api_v1_requirements._CHANGE_ONLY_FIELDS[kind]})

    def test_matches_above_the_ceiling_or_of_a_server_not_shared_stay_here(self):
        pir = self.stored_as(threat_types=["Ransomware"])
        servers = [{"id": "partner", "url": "https://partner.example", "analyse": True},
                   {"id": "silent", "url": "https://silent.example"}]
        tags = {"scraper": ["tlp:red", "tlp:clear"], "partner": ["tlp:green"], "silent": ["tlp:clear"], "manual": []}

        def cached(source_ids, *_, **__):
            source, = source_ids
            return [{"uuid": UNKNOWN, "id": 1, "source_id": source, "info": f"Ransomware {source}",
                     "date": "2026-12-18", "tags": tags[source]}]
        with mock.patch.object(config, "MISP_SERVERS", servers, create=True), \
             mock.patch.object(collection_cache, "cached_source_ids", return_value=list(tags)), \
             mock.patch.object(collection_cache, "get_events", side_effect=cached):
            answer = server.requirement_matches("pir", pir)
            match = self.api("GET", f"/pirs/{pir}/scope-matches").get_json()["matches"][0]
        self.assertEqual({m["source_id"]: m["tlp"] for m in answer["matches"]}, {"partner": "green", "manual": "amber"})
        self.assertEqual((answer["total"], answer["withheld_above_tlp_ceiling"], answer["sources_not_shared"]),
                         (2, 1, ["silent"]))
        described = json.loads(api_v1._OPENAPI_FILE.read_text())["components"]["schemas"]["ScopeMatchList"]
        self.assertEqual(set(match), set(described["properties"]["matches"]["items"]["properties"]))

    def test_every_path_of_the_tools_is_one_of_the_api(self):
        pir = self.stored_as(threat_types=["Ransomware"])
        self.assertIn("stakeholders", server.requirement_options())
        self.assertEqual(server.find_scope_values("sectors", "ban")["values"], ["Bank"])
        self.assertEqual(server.requirement_matches("pir", pir, "7d")["total"], 0)


class TheDescription(Requirements):
    """openapi_v1.json is written by hand, so it is held to the code here."""

    def setUp(self):
        super().setUp()
        self.spec = json.loads(api_v1._OPENAPI_FILE.read_text())
        self.schemas = self.spec["components"]["schemas"]

    def properties(self, name):
        schema = self.schemas[name]
        merged = dict(schema.get("properties", {}))
        for part in schema.get("allOf", []):
            merged |= self.properties(part["$ref"].rsplit("/", 1)[-1]) if "$ref" in part else part.get("properties", {})
        return merged

    def test_the_fields_a_caller_sets_and_gets(self):
        for kind in ("pir", "gir"):
            with self.subTest(kind):
                name = kind.capitalize()
                self.assertEqual(set(self.properties(f"New{name}")), set(api_v1_requirements._FIELDS[kind]))
                self.assertEqual(set(self.properties(f"{name}Changes")),
                                 {*api_v1_requirements._FIELDS[kind], *api_v1_requirements._CHANGE_ONLY_FIELDS[kind]})
                self.assertEqual(set(self.properties(name)), set(self.made(kind)))

    def test_the_filters(self):
        for kind in ("pir", "gir"):
            parameters = self.spec["paths"][f"/{kind}s"]["get"]["parameters"]
            described = {p["name"]: p["schema"]["enum"] for p in parameters if "enum" in p.get("schema", {})}
            expected = {**api_v1_requirements._FILTERS[kind], **api_v1_requirements._SORT}
            self.assertEqual(described, {name: list(choices) for name, choices in expected.items()})

    def test_the_choices(self):
        pir, gir = self.properties("PirChanges"), self.properties("GirChanges")
        for described, choices in ((pir["intel_level"]["items"]["enum"], INTEL_LEVELS),
                                   (pir["priority"]["enum"], MOSCOW_PRIORITIES),
                                   (pir["time_sensitivity"]["enum"], TIME_SENSITIVITIES),
                                   (pir["status"]["enum"], PIR_STATUSES),
                                   (pir["triage_checklist"]["items"]["enum"], api_v1_requirements._TRIAGE_KEYS),
                                   (gir["status"]["enum"], GIR_STATUSES),
                                   (gir["review_cycle"]["enum"], REVIEW_CYCLES),
                                   (self.properties("Triage")["decision"]["enum"], requirements.TRIAGE_DECISIONS)):
            with self.subTest(described):
                self.assertEqual(described, list(choices))

    def test_the_options(self):
        self.assertEqual(set(self.properties("RequirementOptions")),
                         set(self.api("GET", "/requirements/options").get_json()))

    def test_every_reference_is_there(self):
        for kind, name in re.findall(r'"#/components/(\w+)/(\w+)"', api_v1._OPENAPI_FILE.read_text()):
            self.assertIn(name, self.spec["components"][kind])


if __name__ == "__main__":
    unittest.main()
