"""Campaign profiles in the API: creating, changing and deleting one, and
adding and removing its sources.

A profile is made from events of Data collection, never shared wider than its
strictest source, and its sources are read in the background as on the page.
A change can send it for review or back to a draft, and leaves a part the
caller did not change as it is stored. An approved profile is locked. Nothing
is made, changed or added that the API's TLP limit would not hand out.

The campaign store runs for real against the MISP stand-in of
tests/test_campaigns.py, which keeps events; what the cache of Data
collection has of an event is stood in for.

    python -m unittest tests.test_api_v1_campaigns
"""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import config
from tests.test_api_v1 import Api
from tests.test_campaigns import TAG, fake_misp, source
from webapp import audit, campaign_sources, campaigns, collection_cache, misp_store
# One import each: gitleaks takes the second of two module names on one import line for an API key.
from webapp.routes import api_v1
from webapp.routes import api_v1_campaigns

REAL_ZSAZSA_EVENT = misp_store._zsazsa_event
A = "aaaaaaaa-0000-4000-8000-00000000000a"
B = "bbbbbbbb-0000-4000-8000-00000000000b"
RED = "cccccccc-0000-4000-8000-00000000000c"
PIR = "dddddddd-0000-4000-8000-00000000000d"
# The events Data collection lists, by uuid.
ON_DATA_COLLECTION = {A: source(A, tlp="green"), B: source(B, tlp="amber"), RED: source(RED, tlp="red")}


def _from_cache(picked):
    found = [ON_DATA_COLLECTION[uuid] for uuid, source_id in picked
             if uuid in ON_DATA_COLLECTION and source_id == "news"]
    return found, [uuid for uuid, source_id in picked if (uuid, source_id) not in {(s["event_uuid"], "news")
                                                                                    for s in found}]


class CampaignApi(Api):
    def setUp(self):
        super().setUp()
        self.misp = fake_misp()
        self.misp.misp_instance_version = self.version
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for patcher in (
            mock.patch.object(misp_store, "_zsazsa_event", REAL_ZSAZSA_EVENT),
            # The calls a test makes to the store itself, outside a request, too.
            mock.patch.object(misp_store, "_misp", return_value=self.misp),
            mock.patch.object(config, "TAG_CAMPAIGN", TAG, create=True),
            mock.patch.object(collection_cache, "_DB_FILE", str(tmp / "cache.db")),
            mock.patch.object(campaign_sources, "from_cache", side_effect=_from_cache),
            mock.patch.object(campaign_sources, "start_reading"),
            mock.patch.object(misp_store, "list_selectable_pirs", return_value=[SimpleNamespace(uuid=PIR)]),
        ):
            self.enterContext(patcher)
        collection_cache.init_db()

    def client_for(self, url, key, ssl, timeout):
        self.clients.append((key, self.misp))
        return self.misp

    def api(self, method, path, body=None, key="caller-key"):
        return self.client.open(f"/api/v1/campaign-profiles{path}", method=method, headers={"Authorization": key},
                                json=body)

    def created(self, *uuids, title="ARTEX"):
        reply = self.api("POST", "", {"title": title, "sources": [{"event_uuid": u, "source_id": "news"}
                                                                   for u in uuids or (A,)]})
        self.assertEqual(reply.status_code, 201, reply.get_data(as_text=True))
        return reply.get_json()


class Creating(CampaignApi):
    def test_a_profile_starts_from_its_sources_which_are_then_read(self):
        made = self.created(A, B)
        self.assertEqual((made["title"], made["review_state"], made["tlp"]), ("ARTEX", "draft", "amber"))
        self.assertEqual([s["event_uuid"] for s in made["sources"]], [A, B])
        campaign, uuids = campaign_sources.start_reading.call_args.args
        self.assertEqual((campaign.uuid, uuids), (made["uuid"], {A, B}))
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_type"], entry["entity_label"]),
                         ("create", "campaign", made["cp_id"]))
        self.assertEqual(self.client.get(f"/api/v1/campaign-profiles/{made['uuid']}",
                                         headers={"Authorization": "caller-key"}).get_json()["cp_id"], made["cp_id"])

    def test_one_without_sources_is_amber(self):
        reply = self.api("POST", "", {"title": "Lumma wave"})
        self.assertEqual((reply.status_code, reply.get_json()["tlp"], reply.get_json()["sources"]), (201, "amber", []))
        campaign_sources.start_reading.assert_not_called()

    def test_what_it_cannot_take_is_refused_and_nothing_is_made(self):
        for body, text in (({"sources": [{"event_uuid": A, "source_id": "news"}]}, "title is required"),
                           ({"title": " "}, "title"),
                           ({"title": "x", "sources": [A]}, "event_uuid and a source_id"),
                           ({"title": "x", "sources": []}, "list of objects"),
                           ({"title": "x", "sources": [{"event_uuid": A, "source_id": "elsewhere"}]},
                            "not on Data collection"),
                           ({"title": "x", "sources": [{"event_uuid": RED, "source_id": "news"}]}, "TLP:RED"),
                           ({"title": "x", "status": "active"}, "status cannot be set")):
            with self.subTest(body):
                self.assertError(self.api("POST", "", body), 422, text)
        self.assertEqual(self.misp.events, {})

    def test_a_key_that_cannot_write_cannot_make_one(self):
        self.assertError(self.api("POST", "", {"title": "x"}, key="reader-key"), 403, "perm_tagger")


class Changing(CampaignApi):
    def test_the_fields_given_change_and_the_others_are_kept(self):
        made = self.created()
        reply = self.api("PATCH", f"/{made['uuid']}", {"executive_summary": "Phishing of tenants.", "audience": ["SOC"],
                                                        "status": "dormant", "attribution": ["Fighting Ursa"],
                                                        "linked_pir_uuid": PIR})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        changed = reply.get_json()
        self.assertEqual((changed["executive_summary"], changed["audience"], changed["status"], changed["attribution"],
                          changed["linked_pir_uuid"], changed["title"]),
                         ("Phishing of tenants.", ["SOC"], "dormant", ["Fighting Ursa"], PIR, "ARTEX"))
        self.assertEqual(audit.get_logs(limit=1)[0]["action"], "update")

    def test_pirs_misp_could_not_list_are_a_503_not_the_callers_mistake(self):
        def unreadable(*linked, strict=False):
            # As list_selectable_pirs() is when MISP cannot be read.
            if strict:
                raise RuntimeError("MISP search page 1 failed")
            return []

        made = self.created()
        with mock.patch.object(misp_store, "list_selectable_pirs", side_effect=unreadable), \
             self.assertLogs("webapp.routes.api_v1", "WARNING"):
            self.assertError(self.api("PATCH", f"/{made['uuid']}", {"linked_pir_uuid": PIR}), 503, "PIRs")

    def test_the_notes_it_writes_are_read_back(self):
        made = self.created()
        self.api("PATCH", f"/{made['uuid']}", {"notes": "Ask the ISAC about the lures."})
        read = self.client.get(f"/api/v1/campaign-profiles/{made['uuid']}", headers={"Authorization": "caller-key"})
        self.assertEqual(read.get_json()["notes"], "Ask the ISAC about the lures.")

    def test_a_part_the_ai_drafted_stays_a_draft_when_another_changes(self):
        made = self.created()
        campaigns.change(made["uuid"], {"scope_scale": "Dozens of tenants.", "ai_sections": ["scope_scale"]})
        self.api("PATCH", f"/{made['uuid']}", {"executive_summary": "Phishing of tenants."})
        campaign = campaigns.get_campaign(made["uuid"])
        self.assertEqual((campaign.scope_scale, campaign.ai_sections), ("Dozens of tenants.", ["scope_scale"]))
        self.api("PATCH", f"/{made['uuid']}", {"scope_scale": "Hundreds of tenants."})
        campaign = campaigns.get_campaign(made["uuid"])
        self.assertEqual((campaign.ai_sections, campaign.ai_edited), ([], ["scope_scale"]))

    def test_it_is_not_shared_wider_than_its_strictest_source(self):
        made = self.created(B)
        self.assertEqual(self.api("PATCH", f"/{made['uuid']}", {"tlp": "clear"}).get_json()["tlp"], "amber")
        self.assertError(self.api("PATCH", f"/{made['uuid']}", {"tlp": "red"}), 422, "TLP:RED")

    def test_one_a_background_read_left_above_the_limit_comes_back_without_its_content(self):
        made = self.created(B)
        real_save = campaigns.save_profile

        def read_meanwhile(uuid, data, opened):
            # The read of the sources finds the event is TLP:RED after all.
            campaigns.update_sources(uuid, {B: {"tlp": "red"}})
            return real_save(uuid, data, opened)

        with mock.patch.object(campaigns, "save_profile", side_effect=read_meanwhile):
            reply = self.api("PATCH", f"/{made['uuid']}", {"notes": "Secret findings."})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        self.assertEqual(reply.get_json(), {"uuid": made["uuid"], "cp_id": made["cp_id"], "tlp": "red",
                                            "withheld_above_tlp": 1})
        self.assertEqual(campaigns.get_campaign(made["uuid"]).notes, "Secret findings.")

    def test_a_value_that_is_not_valid_is_refused(self):
        uuid = self.created()["uuid"]
        for body, text in (({"status": "paused"}, "status"), ({"analysis": "Done"}, "analysis"),
                           ({"audience": ["Janitor"]}, "audience"), ({"attribution_confidence": "certain"}, "confidence"),
                           ({"linked_pir_uuid": A}, "not an active PIR"), ({"title": ""}, "title"),
                           ({"review_state": "approved"}, "review_state"), ({"cp_id": "CP-1"}, "cp_id cannot be set")):
            with self.subTest(body):
                self.assertError(self.api("PATCH", f"/{uuid}", body), 422, text)

    def test_it_goes_for_review_and_back(self):
        uuid = self.created()["uuid"]
        self.assertEqual(self.api("PATCH", f"/{uuid}", {"review_state": "pending-review"}).get_json()["review_state"],
                         "pending-review")
        self.assertEqual(self.api("PATCH", f"/{uuid}", {"review_state": "draft", "notes": "More to read."})
                         .get_json()["review_state"], "draft")

    def test_an_approved_one_is_locked(self):
        uuid = self.created()["uuid"]
        campaigns.change(uuid, {"review_state": campaigns.APPROVED})
        for method, path, body in (("PATCH", f"/{uuid}", {"notes": "x"}), ("DELETE", f"/{uuid}", None),
                                   ("POST", f"/{uuid}/sources", {"sources": [{"event_uuid": B, "source_id": "news"}]}),
                                   ("DELETE", f"/{uuid}/sources/{A}", None)):
            with self.subTest(method=method, path=path):
                self.assertError(self.api(method, path, body), 409, "approved")
        self.assertEqual(campaigns.get_campaign(uuid).notes, "")

    def test_one_that_is_not_there_is_a_404(self):
        for method, body in (("PATCH", {"notes": "x"}), ("DELETE", None)):
            with self.subTest(method):
                self.assertError(self.api(method, f"/{A}", body), 404, "No such campaign profile")


class Sources(CampaignApi):
    def test_a_source_is_added_and_read_and_can_be_taken_out(self):
        uuid = self.created()["uuid"]
        added = self.api("POST", f"/{uuid}/sources", {"sources": [{"event_uuid": A, "source_id": "news"},
                                                                    {"event_uuid": B, "source_id": "news"}]})
        self.assertEqual(added.status_code, 200, added.get_data(as_text=True))
        # A was there already; B raises the TLP to its own.
        self.assertEqual(([s["event_uuid"] for s in added.get_json()["sources"]], added.get_json()["tlp"]),
                         ([A, B], "amber"))
        self.assertEqual(campaign_sources.start_reading.call_args.args[1], {B})
        removed = self.api("DELETE", f"/{uuid}/sources/{B}")
        self.assertEqual([s["event_uuid"] for s in removed.get_json()["sources"]], [A])
        self.assertError(self.api("DELETE", f"/{uuid}/sources/{B}"), 404, "not a source")

    def test_a_source_the_api_cannot_hand_out_is_refused(self):
        uuid = self.created()["uuid"]
        self.assertError(self.api("POST", f"/{uuid}/sources", {"sources": [{"event_uuid": RED, "source_id": "news"}]}),
                         422, "TLP:RED")
        self.assertEqual([s.event_uuid for s in campaigns.get_campaign(uuid).sources], [A])


class Deleting(CampaignApi):
    def test_it_is_deleted_and_audited(self):
        made = self.created()
        self.assertEqual(self.api("DELETE", f"/{made['uuid']}").status_code, 204)
        self.assertEqual(self.misp.events, {})
        entry = audit.get_logs(limit=1)[0]
        self.assertEqual((entry["action"], entry["entity_label"], entry["details"]), ("delete", made["cp_id"], "api"))

    def test_a_key_that_cannot_write_cannot_delete(self):
        uuid = self.created()["uuid"]
        self.assertError(self.api("DELETE", f"/{uuid}", key="reader-key"), 403)
        self.assertIsNotNone(campaigns.get_campaign(uuid))



class TheDescription(unittest.TestCase):
    def test_it_has_the_fields_a_caller_sets(self):
        schemas = json.loads(api_v1._OPENAPI_FILE.read_text())["components"]["schemas"]
        self.assertEqual(set(schemas["CampaignChanges"]["properties"]), set(api_v1_campaigns._FIELDS))


if __name__ == "__main__":
    unittest.main()
