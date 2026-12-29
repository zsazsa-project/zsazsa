"""The products in the API, read one by one, and the lists of the threat actor
profiles, campaign profiles and indicator feeds.

A product read on its own has the summary its list gives and what its page
shows. A campaign profile leaves out what the analyst left out, as its page
does, and an indicator feed comes without the token of its public URL. The
lists filter as their pages do. It also pins that the OpenAPI description
says what the code returns, and that it shows the records in the order of the
menu.

The products are built by the store's own readers from MISP events; the
getters and lists are stood in for, as in tests/test_api_v1.py.

    python -m unittest tests.test_api_v1_products
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from pymisp import MISPEvent, PyMISP

import config

from tests.test_api_v1 import UUID, Api, _briefing, _campaign, _feed, _fia, _tap, _vea
from webapp import campaign_overview, campaigns, collection_cache, misp_store
# One import each: gitleaks takes the second of two module names on one import line for an API key.
from webapp.routes import api_v1
from webapp.routes import api_v1_products

CAMPAIGN = "00000000-0000-4000-8000-000000000005"
SOURCE = "11111111-0000-4000-8000-000000000001"


def _campaign_with_a_source():
    """A profile of one source, which names Lumma and Vidar. The analyst left
    out Vidar and one of the two indicators."""
    event = MISPEvent()
    event.uuid, event.id, event.date = CAMPAIGN, 5, "2026-11-05"
    event.add_object(campaigns._object({
        "cp_id": "CP-00005", "title": "Lumma wave", "executive_summary": "Stealers by mail.",
        "left_out": [campaign_overview.element_key("malware", "Vidar")], "left_out_indicators": ["198.51.100.9"]}))
    event.add_object(campaigns._source_object({
        "number": 1, "event_uuid": SOURCE, "title": "Lumma returns", "tlp": "green", "cves": ["CVE-2026-1234"],
        "context": [{"kind": "malware", "value": "Lumma"}, {"kind": "malware", "value": "Vidar"}]}))
    return campaigns._campaign_ns(event)


class Products(Api):
    def setUp(self):
        super().setUp()
        briefing = _briefing(1, summary="Quiet day.")
        briefing.stories = [SimpleNamespace(title="Lumma returns", content="Mail lures.", _report_id=12)]
        tap = _tap(2, status="Published", threat_actors=["Fighting Ursa"], tlp="green")
        tap.notes = [SimpleNamespace(id="4", uuid="note", title="Seen again", content="In Poland.", date="2026-11-03")]
        self.products = {
            "/daily-briefings": briefing,
            "/flash-intel-alerts": _fia(1, what_happened=["Mail lures", "Stealer"], feedback_deadline="2026-12-01"),
            "/vulnerability-advisories": _vea(1, immediate_actions=["Patch", "Isolate"]),
            "/threat-actor-profiles": tap,
            "/campaign-profiles": _campaign_with_a_source(),
            "/indicator-feeds": _feed(3, token="s3cr3t-token", public_url_enabled=True, cache_interval="daily",
                                      query={"types": ["domain"]}),
        }
        getters = {"/daily-briefings": (misp_store, "get_briefing"), "/flash-intel-alerts": (misp_store, "get_fia"),
                   "/vulnerability-advisories": (misp_store, "get_vea"),
                   "/threat-actor-profiles": (misp_store, "get_threat_actor_profile"),
                   "/campaign-profiles": (campaigns, "get_campaign"),
                   "/indicator-feeds": (misp_store, "get_indicator_feed")}
        patches = [mock.patch.object(collection_cache, "get_campaign_indicators", return_value=[
            {"event_uuid": SOURCE, "type": "domain", "value": "lumma.example", "to_ids": True, "origin": "attribute",
             "comment": ""},
            {"event_uuid": SOURCE, "type": "ip-dst", "value": "198.51.100.9", "to_ids": False, "origin": "text",
             "comment": ""}])]
        for path, (module, name) in getters.items():
            product = self.products[path]
            patches.append(mock.patch.object(module, name, side_effect=lambda uuid, p=product: p
                                             if uuid == p.uuid else None))
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def get(self, path, key="caller-key", **query):
        return self.client.get("/api/v1" + path, headers={"Authorization": key}, query_string=query)

    def read(self, path, key="caller-key"):
        reply = self.get(f"{path}/{self.products[path].uuid}", key=key)
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        return reply.get_json()


class Reading(Products):
    def test_each_has_the_summary_of_its_list_and_what_its_page_shows(self):
        summaries = {"/daily-briefings": api_v1_products._briefing_json, "/flash-intel-alerts": api_v1_products._fia_json,
                     "/vulnerability-advisories": api_v1_products._vea_json,
                     "/threat-actor-profiles": api_v1_products._tap_json,
                     "/campaign-profiles": api_v1_products._campaign_json,
                     "/indicator-feeds": api_v1_products._feed_json}
        for path, summary in summaries.items():
            with self.subTest(path):
                product = self.read(path)
                self.assertEqual({name: product[name] for name in summary(self.products[path])},
                                 summary(self.products[path]))
        alert = self.read("/flash-intel-alerts")
        self.assertEqual((alert["what_happened"], alert["feedback_deadline"]), (["Mail lures", "Stealer"], "2026-12-01"))
        self.assertEqual(self.read("/vulnerability-advisories")["immediate_actions"], ["Patch", "Isolate"])

    def test_a_briefing_has_its_stories_and_a_profile_its_notes(self):
        self.assertEqual(self.read("/daily-briefings")["stories"], [{"title": "Lumma returns", "content": "Mail lures."}])
        profile = self.read("/threat-actor-profiles")
        self.assertEqual((profile["status"], profile["threat_actors"], profile["notes"][0]["content"]),
                         ("Published", ["Fighting Ursa"], "In Poland."))

    def test_a_campaign_leaves_out_what_the_analyst_left_out(self):
        campaign = self.read("/campaign-profiles")
        self.assertEqual(campaign["context"]["malware"], [{"value": "Lumma", "sources": [1]}])
        self.assertEqual(campaign["indicators"], [{"type": "domain", "value": "lumma.example", "to_ids": True,
                                                   "sources": [1]}])
        self.assertEqual((campaign["sources"][0]["event_uuid"], campaign["sources"][0]["tlp"]), (SOURCE, "green"))
        self.assertEqual([v["cve"] for v in campaign["vulnerabilities"]], ["CVE-2026-1234"])

    def test_a_feed_comes_without_its_token(self):
        reply = self.get(f"/indicator-feeds/{self.products['/indicator-feeds'].uuid}")
        self.assertNotIn("s3cr3t-token", reply.get_data(as_text=True))
        feed = reply.get_json()
        self.assertEqual((feed["query"], feed["caching"], feed["public_url_enabled"]),
                         ({"types": ["domain"]}, "Daily", True))

    def test_the_description_has_the_fields_each_returns(self):
        schemas = api_v1._OPENAPI["components"]["schemas"]

        def properties(name):
            merged = dict(schemas[name].get("properties", {}))
            for part in schemas[name].get("allOf", []):
                merged |= properties(part["$ref"].rsplit("/", 1)[-1]) if "$ref" in part else part["properties"]
            return merged

        for path in self.products:
            with self.subTest(path):
                returned = api_v1._OPENAPI["paths"][f"{path}/{{uuid}}"]["get"]["responses"]["200"]["content"]
                self.assertEqual(set(properties(returned["application/json"]["schema"]["$ref"].rsplit("/", 1)[-1])),
                                 set(self.read(path)))

    def test_one_that_is_not_there_is_a_404(self):
        for path in self.products:
            with self.subTest(path):
                self.assertError(self.get(f"{path}/{UUID}"), 404, "No such")
                self.assertError(self.get(f"{path}/1"), 404)

    def test_a_key_that_cannot_write_can_read(self):
        for path in self.products:
            with self.subTest(path):
                self.assertEqual(self.read(path, key="reader-key")["uuid"], self.products[path].uuid)
        self.assertEqual(self.get(f"/flash-intel-alerts/{self.products['/flash-intel-alerts'].uuid}", key="").status_code,
                         401)


class TheTlpLimit(Products):
    def test_a_product_above_it_is_not_there(self):
        tap = self.products["/threat-actor-profiles"]
        with mock.patch.object(config, "API_MAX_TLP", "clear", create=True):
            self.assertError(self.get(f"/threat-actor-profiles/{tap.uuid}"), 404, "No such")
            with mock.patch.object(misp_store, "list_threat_actor_profiles", side_effect=lambda strict: [tap]):
                body = self.get("/threat-actor-profiles").get_json()
        self.assertEqual((body["profiles"], body["total"], body["withheld_above_tlp"]), ([], 0, 1))
        self.assertEqual(self.read("/threat-actor-profiles")["tlp"], "green")


class Listing(Products):
    def setUp(self):
        super().setUp()
        lists = {
            (misp_store, "list_threat_actor_profiles"): [
                _tap(1, status="Draft", tlp="amber", audience="SOC"), _tap(2, status="Published", tlp="green")],
            (campaigns, "list_campaigns"): [
                _campaign(2, review_state="approved", status="dormant"), _campaign(1, review_state="draft")],
            (misp_store, "list_indicator_feeds"): [
                _feed(1, cache_interval="hourly", token="s3cr3t-token"), _feed(2, tlp="green", audience="SOC")],
        }
        for (module, name), records in lists.items():
            patcher = mock.patch.object(module, name, side_effect=lambda strict, records=records: list(records))
            patcher.start()
            self.addCleanup(patcher.stop)

    def ids(self, path, **query):
        reply = self.get(path, **query)
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        body = reply.get_json()
        key = next(k for k in body if k not in ("page", "limit", "total"))
        return [p.get("tap_id") or p.get("cp_id") or p["feed_id"] for p in body[key]]

    def test_they_filter_as_their_pages(self):
        for path, query, expected in (
                ("/threat-actor-profiles", {}, ["TAP-00001", "TAP-00002"]),
                ("/threat-actor-profiles", {"status": "Published"}, ["TAP-00002"]),
                ("/threat-actor-profiles", {"tlp": "amber", "audience": "SOC"}, ["TAP-00001"]),
                ("/campaign-profiles", {}, ["CP-00002", "CP-00001"]),
                ("/campaign-profiles", {"review_state": "draft"}, ["CP-00001"]),
                ("/campaign-profiles", {"status": "dormant"}, ["CP-00002"]),
                ("/indicator-feeds", {"caching": "Hourly"}, ["FEED-00001"]),
                ("/indicator-feeds", {"caching": "Not cached", "tlp": "green"}, ["FEED-00002"]),
                ("/indicator-feeds", {"audience": "SOC"}, ["FEED-00002"])):
            with self.subTest(path=path, query=query):
                self.assertEqual(self.ids(path, **query), expected)

    def test_a_filter_value_it_does_not_have_is_refused(self):
        for path, query in (("/threat-actor-profiles", {"status": "draft"}),
                            ("/campaign-profiles", {"status": "active-ish"}),
                            ("/indicator-feeds", {"caching": "daily"})):
            with self.subTest(path=path, query=query):
                self.assertError(self.get(path, **query), 422, next(iter(query)))

    def test_a_feed_list_has_no_token(self):
        self.assertNotIn("s3cr3t-token", self.get("/indicator-feeds").get_data(as_text=True))

    def test_a_search_misp_failed_is_a_503_not_an_empty_list(self):
        misp_store.list_indicator_feeds.side_effect = RuntimeError("MISP search page 1 failed")
        with self.assertLogs("webapp.routes.api_v1", "WARNING"):
            self.assertError(self.get("/indicator-feeds"), 503, "feeds")


class StrictLists(unittest.TestCase):
    """A list read for the API raises when MISP refuses the search, so the
    caller gets a 503 rather than a list that looks empty."""

    def test_the_profiles_and_the_feeds_raise_when_asked_to(self):
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.search.return_value = {"errors": "Too many requests"}
        with mock.patch.object(misp_store, "_misp", return_value=misp):
            for list_records in (misp_store.list_threat_actor_profiles, misp_store.list_indicator_feeds):
                with self.subTest(list_records.__name__):
                    self.assertEqual(list_records(), [])
                    with self.assertRaises(RuntimeError):
                        list_records(strict=True)


class TheOrder(unittest.TestCase):
    def test_the_records_come_in_the_order_of_the_menu(self):
        spec = api_v1._OPENAPI
        order = [tag["name"] for tag in spec["tags"]]
        self.assertEqual(order, ["Stakeholders", "PIRs", "GIRs", "RFIs", "Daily threat briefings", "Flash intel alerts",
                                 "Vulnerability advisories", "Threat actor profiles", "Campaign profiles",
                                 "Indicator feeds", "Detection engineering requests"])
        # The paths too, so the file reads as the page shows it. One of two
        # tags, as /requirements/options, comes after the paths of both.
        last = [max(order.index(tag) for op in item.values() if isinstance(op, dict) for tag in op["tags"])
                for item in spec["paths"].values()]
        self.assertEqual(last, sorted(last))


if __name__ == "__main__":
    unittest.main()
