"""Threat actor profiles in the API: creating, changing and deleting one, and
the checks of misp_store.tap_field_errors() that the profile form shares.

A profile is stored as its form stores it, a change keeps what it does not
name, and a published profile is locked. Nothing is made or changed that the
API's TLP limit would not hand out. The store is stood in for where it writes
to MISP; a profile is read back through the store's own object reader.

    python -m unittest tests.test_api_v1_threat_actor_profiles
"""

import json
import unittest
from datetime import date
from types import SimpleNamespace
from unittest import mock

import config
from tests.test_api_v1 import Api, _product
from webapp import audit, misp_store
# One import each: gitleaks takes the second of two module names on one import line for an API key.
from webapp.routes import api_v1
from webapp.routes import api_v1_threat_actor_profiles

STORED = "00000000-0000-4000-8000-000000000002"
NEW = "00000000-0000-4000-8000-000000000007"
PIR = "dddddddd-0000-4000-8000-00000000000d"
FEED = "eeeeeeee-0000-4000-8000-00000000000e"
ACTOR_TYPES = [{"name": "State-Nexus Actors", "description": ""}, {"name": "Hacktivists", "description": ""}]
FORM = {"title": "Fighting Ursa", "audience": ["SOC", "CISO / Leadership"], "threat_actors": ["APT28"],
        "summary": "Russian military intelligence.", "tlp": "green", "actor_types": ["State-Nexus Actors"],
        "source_reliability": "B", "source_credibility": "2", "assessment_confidence": "moderate",
        "review_date": "2027-03-01", "linked_pir_uuid": PIR, "indicator_feeds": [FEED],
        "sectors": ["Government"], "external_references": ["https://attack.mitre.org/groups/G0007/"]}


def _profile(n, **data):
    return _product(misp_store._tap_obj, misp_store._tap_ns, n, **data)


class TapApi(Api):
    def setUp(self):
        super().setUp()
        self.taps = {STORED: _profile(2, tap_id="TAP-00002", title="Lazarus", audience="SOC", tlp="amber", summary="DPRK.",
                                  review_date="2027-01-15", linked_pir_uuid="retired-pir",
                                  creator="analyst@example.org")}
        for patcher in (
            mock.patch.object(config, "THREAT_ACTOR_TYPES", ACTOR_TYPES, create=True),
            mock.patch.object(misp_store, "get_threat_actor_profile", side_effect=self.taps.get),
            mock.patch.object(misp_store, "create_threat_actor_profile", side_effect=self.create_tap),
            mock.patch.object(misp_store, "update_threat_actor_profile", side_effect=self.update_tap),
            mock.patch.object(misp_store, "delete_threat_actor_profile", side_effect=self.taps.pop),
            # The PIRs of list_pirs(): one active, one retired.
            mock.patch.object(misp_store, "list_pirs", return_value=[SimpleNamespace(uuid=PIR, status="Active"),
                                                                     SimpleNamespace(uuid="retired-pir",
                                                                                     status="Closed")]),
            mock.patch.object(misp_store, "list_indicator_feeds", return_value=[SimpleNamespace(uuid=FEED)]),
        ):
            self.enterContext(patcher)

    def create_tap(self, data):
        data["tap_id"] = "TAP-00007"
        self.taps[NEW] = _profile(7, **data)
        return NEW

    def update_tap(self, uuid, data):
        self.taps[uuid] = _profile(2, **data)
        return uuid

    def api(self, method, path="", body=None, key="caller-key"):
        return self.client.open(f"/api/v1/threat-actor-profiles{path}", method=method,
                                headers={"Authorization": key}, json=body)


class Creating(TapApi):
    def test_a_profile_is_stored_as_the_form_stores_it(self):
        reply = self.api("POST", body=FORM)
        self.assertEqual(reply.status_code, 201, reply.get_data(as_text=True))
        self.assertEqual(reply.headers["Location"], f"/api/v1/threat-actor-profiles/{NEW}")
        data = misp_store.create_threat_actor_profile.call_args.args[0]
        self.assertEqual((data["audience"], data["review_date"]), ("SOC, CISO / Leadership", "2027-03-01"))
        made = reply.get_json()
        self.assertEqual((made["tap_id"], made["status"], made["tlp"], made["audience"], made["sectors"]),
                         ("TAP-00007", "Draft", "green", ["SOC", "CISO / Leadership"], ["Government"]))
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_type"], entry["entity_label"], entry["details"]),
                         ("create", "threat-actor-profile", "TAP-00007", "api"))

    def test_one_without_a_tlp_is_amber(self):
        reply = self.api("POST", body={"title": "Lazarus", "audience": ["SOC"]})
        self.assertEqual((reply.status_code, reply.get_json()["tlp"]), (201, "amber"))

    def test_what_the_form_would_refuse_is_refused_and_nothing_is_made(self):
        for changes, text in (({"title": None}, "Title is required"),
                              ({"audience": []}, "at least one audience"),
                              ({"audience": ["Janitor"]}, "Janitor"),
                              ({"tlp": "purple"}, "The TLP has to be one of"),
                              ({"tlp": "red"}, "TLP:RED"),
                              ({"source_reliability": "G"}, "source reliability"),
                              ({"origin_confidence": "certain"}, "origin confidence"),
                              ({"actor_types": ["Pirates"]}, "Not a threat actor type: Pirates"),
                              ({"review_date": "next spring"}, "review_date has to be a date"),
                              ({"indicator_feeds": ["gone"]}, "not an indicator feed: gone"),
                              ({"status": "Published"}, "status cannot be set"),
                              ({"tap_id": "TAP-00001"}, "tap_id cannot be set")):
            with self.subTest(changes):
                body = {key: value for key, value in {**FORM, **changes}.items() if value is not None}
                self.assertError(self.api("POST", body=body), 422, text)
        misp_store.create_threat_actor_profile.assert_not_called()

    def test_a_key_that_cannot_write_cannot_make_one(self):
        self.assertError(self.api("POST", body=FORM, key="reader-key"), 403, "perm_tagger")

    def test_pirs_or_feeds_misp_could_not_list_are_a_503_not_the_callers_mistake(self):
        def unreadable(strict=False):
            # As a store list is when MISP cannot be read.
            if strict:
                raise RuntimeError("MISP search page 1 failed")
            return []

        cases = (("list_pirs", "linked_pir_uuid", PIR), ("list_indicator_feeds", "indicator_feeds", [FEED]))
        for listed, field, value in cases:
            with self.subTest(field), mock.patch.object(misp_store, listed, side_effect=unreadable), \
                 self.assertLogs("webapp.routes.api_v1", "WARNING"):
                self.assertError(self.api("POST", body={**FORM, field: value}), 503, "Try again")
        misp_store.create_threat_actor_profile.assert_not_called()

    def test_misp_refusing_it_is_a_502(self):
        misp_store.create_threat_actor_profile.side_effect = RuntimeError("add threat actor profile object: denied")
        self.assertError(self.api("POST", body=FORM), 502, "denied")


class Changing(TapApi):
    def test_a_change_keeps_what_it_does_not_name(self):
        reply = self.api("PATCH", f"/{STORED}", {"sectors": ["Finance"], "summary": "DPRK, financially driven."})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        uuid, data = misp_store.update_threat_actor_profile.call_args.args
        self.assertEqual((uuid, data["title"], data["audience"], data["review_date"], data["creator"]),
                         (STORED, "Lazarus", "SOC", date(2027, 1, 15), "analyst@example.org"))
        changed = reply.get_json()
        self.assertEqual((changed["summary"], changed["sectors"], changed["title"]),
                         ("DPRK, financially driven.", ["Finance"], "Lazarus"))
        self.assertEqual(audit.get_logs(limit=1)[0]["details"], "api; sectors, summary")

    def test_the_pir_it_has_stays_linked_while_no_longer_active(self):
        self.assertEqual(self.api("PATCH", f"/{STORED}", {"summary": "DPRK."}).get_json()["linked_pir_uuid"],
                         "retired-pir")
        self.assertError(self.api("POST", body={**FORM, "linked_pir_uuid": "retired-pir"}), 422, "not an active PIR")

    def test_what_the_profile_has_from_before_does_not_stop_a_change(self):
        """A feed deleted since and an actor type taken out of the settings stay, as on the page."""
        self.taps[STORED].indicator_feeds = ["0b0b0b0b-0000-4000-8000-00000000dead"]
        self.taps[STORED].actor_types = ["Script kiddies"]
        self.assertEqual(self.api("PATCH", f"/{STORED}", {"summary": "DPRK."}).status_code, 200)
        data = misp_store.update_threat_actor_profile.call_args.args[1]
        self.assertEqual((data["indicator_feeds"], data["actor_types"]),
                         (["0b0b0b0b-0000-4000-8000-00000000dead"], ["Script kiddies"]))
        self.assertError(self.api("PATCH", f"/{STORED}", {"actor_types": ["Script kiddies"]}), 422, "Script kiddies")

    def test_an_empty_change_writes_nothing(self):
        self.assertEqual(self.api("PATCH", f"/{STORED}", {}).get_json()["title"], "Lazarus")
        misp_store.update_threat_actor_profile.assert_not_called()

    def test_a_published_profile_is_locked(self):
        self.taps[STORED].status = "Published"
        self.assertError(self.api("PATCH", f"/{STORED}", {"summary": "x"}), 409, "published")
        self.assertError(self.api("DELETE", f"/{STORED}"), 409, "published")
        misp_store.update_threat_actor_profile.assert_not_called()
        misp_store.delete_threat_actor_profile.assert_not_called()

    def test_nothing_goes_above_the_tlp_limit(self):
        self.assertError(self.api("PATCH", f"/{STORED}", {"tlp": "red"}), 422, "TLP:RED")
        self.taps[STORED].tlp = "red"
        self.assertError(self.api("PATCH", f"/{STORED}", {"summary": "x"}), 404, "No such threat actor profile")
        self.assertError(self.api("DELETE", f"/{STORED}"), 404)
        misp_store.update_threat_actor_profile.assert_not_called()

    def test_one_that_is_not_there_is_a_404(self):
        self.assertError(self.api("PATCH", "/9d2b6c1e-4f3a-4b8e-a7d5-0c1e2f3a4b5c", {"summary": "x"}), 404)


class Deleting(TapApi):
    def test_a_draft_is_deleted(self):
        self.assertEqual(self.api("DELETE", f"/{STORED}").status_code, 204)
        self.assertNotIn(STORED, self.taps)
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"]), ("delete", "TAP-00002"))

    def test_a_key_that_cannot_write_cannot_delete(self):
        self.assertError(self.api("DELETE", f"/{STORED}", key="reader-key"), 403)
        self.assertIn(STORED, self.taps)


class TheDescription(unittest.TestCase):
    def test_it_has_the_fields_a_caller_sets(self):
        schemas = json.loads(api_v1._OPENAPI_FILE.read_text())["components"]["schemas"]
        self.assertEqual(set(schemas["ThreatActorProfileChanges"]["properties"]),
                         set(api_v1_threat_actor_profiles._FIELDS))
        self.assertEqual(schemas["NewThreatActorProfile"]["properties"], schemas["ThreatActorProfileChanges"]["properties"])


class TheChecks(unittest.TestCase):
    """misp_store.tap_field_errors(), which the profile form checks with too."""

    def setUp(self):
        self.enterContext(mock.patch.object(config, "THREAT_ACTOR_TYPES", ACTOR_TYPES, create=True))

    def test_what_the_form_offers_passes(self):
        form = {**FORM, "audience": "SOC, CISO / Leadership", "review_date": date(2027, 3, 1)}
        self.assertEqual(misp_store.tap_field_errors(form), [])

    def test_a_galaxy_value_misp_does_not_know_is_kept(self):
        self.assertEqual(misp_store.tap_field_errors({"title": "x", "audience": "SOC", "sectors": ["Moon base"],
                                                      "threat_actors": ["Not in the galaxy"]}), [])

    def test_each_wrong_field_has_its_message(self):
        errors = misp_store.tap_field_errors({"title": " ", "audience": "", "tlp": "white",
                                              "source_credibility": "9", "assessment_confidence": "sure",
                                              "actor_types": ["Hacktivists", "Pirates"]})
        self.assertEqual(errors, ["Title is required.", "Select at least one audience.",
                                  "The TLP has to be one of: clear, green, amber, amber+strict, red.",
                                  "The source credibility has to be one of: 1, 2, 3, 4, 5, 6, or none.",
                                  "The assessment confidence has to be one of: low, moderate, high, or none.",
                                  "Not a threat actor type: Pirates."])


if __name__ == "__main__":
    unittest.main()
