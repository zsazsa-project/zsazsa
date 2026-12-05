"""The MCP server (run_mcp.py, mcp_server/): who may ask, what it hands out,
and how it finds products and stories.

A caller is the MISP user of the authkey in ZSAZSA_MISP_AUTHKEY, asked of the
webapp MISP on every call; without a key MISP accepts, a tool answers nothing
and does no work. MCP_MAX_TLP caps what leaves the server: records above it
are only counted, also in the scope counts of a period, and an event without a
TLP tag counts as amber. Article text is found through MISP's event report
index, with the longest word in the request body and the other words checked
here, and the events of the reports read by id. Another MISP server is only
searched when its "Analyse its events" is on, the consent to its text going to
a model. A story's status is what zsazsa recorded about it, and a product names
the stories it used. A product's private fields, such as a feed token, never
leave, and get_record returns products and collected stories only, never
another zsazsa record such as a PIR. A record above the ceiling is counted
once, however often it comes up. A failing source is named in the coverage,
and the audit entry of a call has its arguments and number of results, not its
content.

MISP is an autospec of PyMISP, the database is temporary, and nothing is sent
over the network.

    python -m unittest tests.test_mcp_server
"""

import json
import os
import tempfile
import unittest
from unittest import mock

import requests
from mcp.server.mcpserver.exceptions import ToolError
from pymisp import MISPEvent, PyMISP

import config
from analyser import event_state
from core import db
from mcp_server import access, search, server
from webapp import collection_cache, misp_store

STORY = "11111111-1111-4111-8111-111111111111"
OTHER_STORY = "22222222-2222-4222-8222-222222222222"
PRODUCT = "33333333-3333-4333-8333-333333333333"
SCRAPER = {"id": "scraper", "kind": "scraper", "label": "MISP scraper", "url": "https://scraper.example"}
PARTNER = {"id": "partner", "kind": "misp", "label": "Partner MISP", "url": "https://partner.example",
           "api_key": "p", "verify_tls": True, "tags": [], "tags_and": [], "tags_not": [],
           "org_filter_type": "", "org_filter": [], "analyse": True}
MANUAL = {"id": "manual-desk", "kind": "manual", "label": "Desk", "url": "https://webapp.example", "api_key": "w",
          "verify_tls": True, "source_tag": 'zsazsa:source="desk"'}


def _event(uuid, info, tags=(), eid="1", date="2026-11-10", reports=(), published=True):
    event = MISPEvent()
    event.uuid, event.id, event.info, event.date, event.published = uuid, eid, info, date, published
    for tag in tags:
        event.add_tag(tag)
    for name, content in reports:
        event.add_event_report(name=name, content=content)
    return event


def _story(uuid, info, tags=(), **kwargs):
    return _event(uuid, info, [config.SCRAPER_MARKER_TAG, *tags], **kwargs)


def _client(events, report_rows=()):
    """A PyMISP stand-in answering event searches from ``events`` and report
    searches from ``report_rows``, as (event, name, content)."""
    client = mock.create_autospec(PyMISP, instance=True)

    def search_events(**kwargs):
        if kwargs.get("page", 1) > 1:
            return []
        found = list(events)
        if "eventinfo" in kwargs:
            found = [e for e in found if kwargs["eventinfo"].strip("%").lower() in e.info.lower()]
        if "eventid" in kwargs:
            found = [e for e in found if str(e.id) in kwargs["eventid"]]
        if "uuid" in kwargs:
            wanted = kwargs["uuid"] if isinstance(kwargs["uuid"], list) else [kwargs["uuid"]]
            found = [e for e in found if e.uuid in wanted]
        if isinstance(kwargs.get("tags"), list):
            found = [e for e in found if set(kwargs["tags"]) & {t.name for t in e.tags}]
        if "value" in kwargs:
            found = [e for e in found if any(a.value == kwargs["value"] for a in e.attributes)]
        return found

    def direct_call(url, data=None, *args, **kwargs):
        value = (data or {}).get("value", "").lower()
        return [{"EventReport": {"event_id": str(e.id), "name": name, "content": content, "deleted": False}}
                for e, name, content in report_rows if value in f"{name} {content}".lower()]

    client.search.side_effect = search_events
    client.direct_call.side_effect = direct_call
    return client


class _Base(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(config, "MCP_MAX_TLP", "amber", create=True))
        self.enterContext(mock.patch.object(search, "_story_path", side_effect=lambda uuid, sid: f"/s/{uuid}"))
        self.enterContext(mock.patch.object(search, "_product_path", side_effect=lambda kind, uuid: f"/p/{uuid}"))
        self.decisions = self.enterContext(mock.patch.object(search, "_decisions", return_value={}))
        self.products = _client([])
        self.enterContext(mock.patch.object(misp_store, "_misp", return_value=self.products))
        self.clients = {}
        self.enterContext(mock.patch.object(search, "_source_client", side_effect=lambda src: self.clients[src["id"]]))
        self.enterContext(mock.patch.object(collection_cache, "_build_sources", return_value=[dict(SCRAPER)]))


class Caller(unittest.TestCase):
    def setUp(self):
        self.get = self.enterContext(mock.patch.object(access.requests, "get"))

    def answer(self, status=200, body=None):
        self.get.return_value = mock.Mock(status_code=status, json=mock.Mock(return_value=body))

    def test_no_key_is_refused_without_asking_misp(self):
        with mock.patch.dict(os.environ, {access.AUTHKEY_ENV: ""}):
            with self.assertRaises(access.AccessDenied):
                access.caller_email()
        self.get.assert_not_called()

    def test_the_key_is_asked_of_the_webapp_misp(self):
        self.answer(body={"User": {"email": "analyst@example.org", "disabled": False}})
        with mock.patch.object(config, "MISP_WEBAPP_URL", "https://misp.example/"), \
                mock.patch.object(config, "MISP_WEBAPP_VERIFYCERT", True):
            self.assertEqual(access.caller_email("secret-key"), "analyst@example.org")
        url, kwargs = self.get.call_args.args[0], self.get.call_args.kwargs
        self.assertEqual(url, "https://misp.example/users/view/me.json")
        self.assertEqual((kwargs["headers"]["Authorization"], kwargs["verify"]), ("secret-key", True))
        self.assertIn("timeout", kwargs)

    def test_misp_refusing_or_failing_refuses_the_caller(self):
        for label, status, body in (("refused", 403, {"message": "Authentication failed."}),
                                    ("errors", 200, {"errors": "Invalid key"}),
                                    ("disabled", 200, {"User": {"email": "a@example.org", "disabled": True}}),
                                    ("no email", 200, {"User": {"email": ""}})):
            with self.subTest(label):
                self.answer(status, body)
                with self.assertRaises(access.AccessDenied):
                    access.caller_email("key")

    def test_unreachable_misp_refuses_the_caller(self):
        self.get.side_effect = requests.ConnectionError("down")
        with self.assertLogs("mcp_server.access", "WARNING"), self.assertRaises(access.AccessDenied):
            access.caller_email("key")


class TlpCeiling(unittest.TestCase):
    def test_amber_lets_out_amber_and_below_only(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "amber", create=True):
            for tlp, allowed in (("clear", True), ("TLP:GREEN", True), ("tlp:amber", True), ("amber+strict", False),
                                 ("tlp:red", False), ("tlp:purple", False)):
                with self.subTest(tlp):
                    self.assertIs(access.allowed(tlp), allowed)

    def test_a_ceiling_that_names_no_level_fails_closed(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "purple", create=True), \
                self.assertLogs("mcp_server.access", "WARNING"):
            self.assertEqual(access.ceiling(), "clear")
            self.assertFalse(access.allowed("green"))

    def test_an_untagged_story_counts_as_amber(self):
        self.assertEqual(access.story_tlp([config.SCRAPER_MARKER_TAG]), "amber")

    def test_a_product_counts_at_the_strictest_of_its_tag_and_field(self):
        self.assertEqual(access.product_tlp(["tlp:green"], "red"), "red")
        self.assertEqual(access.product_tlp([], ""), "amber")


class StorySearch(_Base):
    def test_article_text_is_searched_on_the_longest_word_in_the_body(self):
        hit = _story(STORY, "Weekly digest", eid="7")
        miss = _story(OTHER_STORY, "Retail news", eid="8")
        self.clients["scraper"] = client = _client([hit, miss], [(hit, "article", "Ransomware hit a hospital"),
                                                                 (miss, "article", "Ransomware hit a shop")])
        result = search.search_stories(query="ransomware hospital")
        client.direct_call.assert_called_once_with("eventReports/index", {"value": "ransomware"})
        by_id = [c.kwargs["eventid"] for c in client.search.call_args_list if "eventid" in c.kwargs]
        self.assertEqual([sorted(ids) for ids in by_id], [["7", "8"]])
        self.assertEqual([s["uuid"] for s in result["stories"]], [STORY])
        self.assertEqual(result["stories"][0]["matched_on"], ["query: article text"])
        self.assertIn("hospital", result["stories"][0]["excerpt"])

    def test_an_event_the_source_does_not_collect_is_left_out(self):
        stray = _event(STORY, "Ransomware wave", [], eid="7")
        self.clients["scraper"] = _client([stray])
        self.assertEqual(search.search_stories(query="ransomware")["stories"], [])

    def test_rejected_stories_are_in_unless_left_out(self):
        rejected = _story(STORY, "Ransomware wave", [collection_cache.WORKFLOW_REJECTED_TAG])
        self.clients["scraper"] = _client([rejected])
        self.assertEqual(search.search_stories(query="ransomware")["stories"][0]["status"]["summary"], "rejected")
        self.assertEqual(search.search_stories(query="ransomware", include_rejected=False)["stories"], [])

    def test_a_red_story_is_counted_not_shown(self):
        self.clients["scraper"] = _client([_story(STORY, "Ransomware wave", ["tlp:red"])])
        result = search.search_stories(query="ransomware")
        self.assertEqual((result["stories"], result["coverage"]["withheld_above_tlp_ceiling"]), ([], 1))

    def test_a_failing_source_is_named_and_the_others_still_answer(self):
        self.enterContext(mock.patch.object(collection_cache, "_build_sources",
                                            return_value=[dict(SCRAPER), dict(PARTNER)]))
        self.clients["scraper"] = _client([_story(STORY, "Ransomware wave")])
        self.clients["partner"] = broken = mock.create_autospec(PyMISP, instance=True)
        broken.direct_call.side_effect = requests.ConnectionError("partner is down")
        with self.assertLogs("mcp_server.search", "WARNING"):
            result = search.search_stories(query="ransomware")
        self.assertEqual(result["coverage"]["sources_searched"], ["scraper"])
        self.assertEqual(result["coverage"]["sources_failed"], [{"source": "partner", "error": "partner is down"}])
        self.assertEqual(len(result["stories"]), 1)

    def test_another_server_is_searched_only_when_analysing_it_is_on(self):
        silent = dict(PARTNER, id="silent", label="Silent MISP", analyse=False)
        self.enterContext(mock.patch.object(collection_cache, "_build_sources",
                                            return_value=[dict(SCRAPER), dict(PARTNER), silent]))
        self.clients["scraper"] = _client([])
        self.clients["partner"] = _client([_event(STORY, "Ransomware wave")])
        self.clients["silent"] = untouched = _client([_event(OTHER_STORY, "Ransomware elsewhere")])
        result = search.search_stories(query="ransomware")
        self.assertEqual([s["uuid"] for s in result["stories"]], [STORY])
        self.assertEqual(result["coverage"]["sources_not_shared"], ["silent"])
        untouched.search.assert_not_called()
        untouched.direct_call.assert_not_called()

    def test_input_that_names_nothing_is_refused(self):
        for label, kwargs in (("dates", {"date_from": "2026-12-01", "date_to": "2026-11-01"}),
                              ("cve", {"cve": "CVE-26-1"}),
                              ("source", {"query": "x", "sources": ["nowhere"]})):
            with self.subTest(label), self.assertRaises(ValueError):
                search.search_stories(**kwargs)
        with self.assertRaises(ValueError):
            search.get_record("12; DROP")

    def test_an_alias_from_the_galaxy_finds_the_article(self):
        self.products.direct_call.side_effect = lambda url, data=None, *a, **k: (
            [{"GalaxyCluster": {"uuid": "c1", "type": "threat-actor", "value": "APT28",
                                "tag_name": 'misp-galaxy:threat-actor="APT28"',
                                "GalaxyElement": [{"key": "synonyms", "value": "Fancy Bear"}]}}]
            if data == {"value": "APT28"} else [])
        story = _story(STORY, "Phishing in Ukraine", eid="7")
        self.clients["scraper"] = _client([story], [(story, "article", "Attributed to Fancy\nBear.")])
        result = search.search_stories(threat_actor="APT28")
        self.assertEqual(result["stories"][0]["matched_on"], ["threat_actor: article text, as Fancy Bear"])

    def test_dates_must_be_dates(self):
        with self.assertRaises(ValueError):
            search.search_stories(query="x", date_from="last week")

    def test_a_cve_or_a_name_does_not_match_a_longer_one(self):
        story = _story(STORY, "APT28 is back", eid="7")
        self.clients["scraper"] = _client([story], [(story, "article", "Patch CVE-2026-12345 now.")])
        self.assertEqual(search.search_stories(cve="CVE-2026-1234")["stories"], [])
        self.assertEqual(search.search_stories(threat_actor="APT2")["stories"], [])
        self.assertEqual(len(search.search_stories(cve="CVE-2026-12345")["stories"]), 1)


class StoryStatus(_Base):
    def test_the_status_is_what_was_recorded(self):
        cov = search._coverage()
        tags = [collection_cache.dismissed_tag(), collection_cache.followup_tag(), 'zsazsa:product="flash-intel"',
                'workflow:state="ongoing"']
        decision = {"verdict": {"relevant": False}, "outcomes": {"vea": {"outcome": "no advisory", "decided_on": "x"}},
                    "closed_at": 1764000000, "reason": "not relevant to any PIR"}
        status = search._story_status(tags, decision, [], cov)
        self.assertEqual((status["dismissed"], status["follow_up"], status["product_tags"], status["workflow_state"]),
                         (True, True, ["flash-intel"], "ongoing"))
        self.assertEqual(status["analyser"]["outcomes"], {"vea": "no advisory"})
        self.assertEqual((status["analyser"]["reason"], status["summary"]), ("not relevant to any PIR", "rejected"))
        self.assertNotIn("relevance_verdict", status["analyser"])
        self.assertEqual(search._story_status(tags, decision, [], cov, full=True)["analyser"]["relevance_verdict"],
                         {"relevant": False})

    def test_a_briefing_names_its_stories_and_its_also_seen(self):
        briefing = _event(PRODUCT, "[zsazsa:briefing] 2026-11-10", ['zsazsa:ctiproduct="daily-briefing"', "tlp:green"],
                          reports=[("[story-01]", json.dumps({"source_event_uuid": STORY}))])
        obj = misp_store._build_obj("zsazsa-daily-briefing")
        misp_store._oa(obj, "also-seen", json.dumps([{"source_event_uuid": OTHER_STORY}]))
        misp_store._oa(obj, "review-state", "published")
        briefing.add_object(obj)
        by_story = search._products_by_story([briefing])
        self.assertEqual([(p["uuid"], p["state"], role) for p, role in by_story[STORY]], [(PRODUCT, "published", "source")])
        self.assertEqual([role for _p, role in by_story[OTHER_STORY]], ["also seen"])

    def test_a_red_product_using_a_story_is_counted_not_named(self):
        cov = search._coverage()
        red = {"uuid": PRODUCT, "type": "Flash intel alert", "title": "Secret", "state": "draft", "tlp": "RED"}
        status = search._story_status([], None, [(red, "source")], cov)
        self.assertEqual((status["products"], cov["withheld_above_tlp_ceiling"]), ([], 1))

    def test_a_red_product_is_counted_once_for_all_its_stories(self):
        red = _event(PRODUCT, "[zsazsa:fia] Secret", ['zsazsa:ctiproduct="flash-intel"', "tlp:red"])
        obj = misp_store._build_obj("zsazsa-flash-intel")
        misp_store._oa(obj, "source-event-uuid", json.dumps([STORY, OTHER_STORY]))
        red.add_object(obj)
        self.products.search.side_effect = None
        self.products.search.return_value = [red]
        self.clients["scraper"] = _client([_story(STORY, "Ransomware one"), _story(OTHER_STORY, "Ransomware two",
                                                                                    eid="2")])
        result = search.search_stories(query="ransomware")
        self.assertEqual([s["status"]["products"] for s in result["stories"]], [[], []])
        self.assertEqual(result["coverage"]["withheld_above_tlp_ceiling"], 1)
        self.assertNotIn("_withheld", result["coverage"])

    def test_a_story_record_has_its_article_and_event_log(self):
        story = _story(STORY, "Ransomware wave", eid="7",
                       reports=[("Report from raw HTML https://example.org/a", "The article text."),
                                (collection_cache.REJECTION_PREFIX, "Not relevant to any PIR.")])
        self.clients["scraper"] = _client([story])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(config, "DB_FILE", os.path.join(tmp, "test.db")):
            db.init_db()
            db.log_event(STORY, "Ransomware wave", "feed", "declined", "not relevant", "scraper")
            db.log_event(OTHER_STORY, "Other", "feed", "made", "", "scraper")
            record = search.get_record(STORY, "scraper")["record"]
        self.assertEqual(record["article"], {"text": "The article text.", "cut_short": False})
        self.assertEqual(record["analyser_rejection_note"], "Not relevant to any PIR.")
        self.assertEqual([(h["outcome"], h["detail"]) for h in record["history"]], [("declined", "not relevant")])

    def test_recorded_decisions_are_read_for_a_batch(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(config, "DB_FILE", os.path.join(tmp, "test.db")):
            db.init_db()
            event_state.close("partner", STORY, "out of scope")
            event_state.save_outcome("partner", STORY, "vea", "no advisory")
            found = event_state.recorded("partner", [STORY, OTHER_STORY])
        self.assertEqual(list(found), [STORY])
        self.assertEqual((found[STORY]["reason"], found[STORY]["outcomes"]["vea"]["outcome"]),
                         ("out of scope", "no advisory"))
        self.assertIsNotNone(found[STORY]["closed_at"])


class Period(_Base):
    def test_withheld_stories_are_left_out_of_the_scope_counts(self):
        actor = 'misp-galaxy:threat-actor="APT99"'
        self.clients["scraper"] = _client([_story(STORY, "Seen widely", [actor, "tlp:green"]),
                                           _story(OTHER_STORY, "Kept close", [actor, "tlp:red", 'misp-galaxy:sector="Energy"'],
                                                  eid="2")])
        overview = search.period_overview("2026-11-01", "2026-11-30")
        self.assertEqual(overview["counts"]["stories"], 1)
        self.assertEqual(overview["counts"]["stories_by_threat_actor"], [{"value": "APT99", "count": 1}])
        self.assertEqual(overview["counts"]["stories_by_sector"], [])
        self.assertEqual(overview["coverage"]["withheld_above_tlp_ceiling"], 1)
        self.assertNotIn("Kept close", json.dumps(overview))

    def test_the_period_is_searched_with_the_source_filter(self):
        self.clients["scraper"] = client = _client([])
        search.period_overview("2026-11-01", "2026-11-30")
        kwargs = client.search.call_args_list[0].kwargs
        self.assertEqual((kwargs["tags"], kwargs["date_from"], kwargs["date_to"], kwargs["excludeLocalTags"]),
                         ([config.SCRAPER_MARKER_TAG], "2026-11-01", "2026-11-30", False))


class Products(_Base):
    def feed(self):
        feed = _event(PRODUCT, "[zsazsa:feed] SOC feed", ['zsazsa:ctiproduct="indicator-feed"', "tlp:green"])
        obj = misp_store._build_obj("zsazsa-indicator-feed")
        misp_store._oa(obj, "name", "SOC feed")
        misp_store._oa(obj, "token", "do-not-leak-this-token")
        misp_store._oa(obj, "public-url", "https://zsazsa.example/feed/do-not-leak-this-token")
        feed.add_object(obj)
        return feed

    def test_a_product_record_has_no_private_fields(self):
        self.products.search.side_effect = None
        self.products.search.return_value = [self.feed()]
        record = search.get_record(PRODUCT)["record"]
        self.assertEqual(record["fields"]["name"], "SOC feed")
        self.assertNotIn("do-not-leak-this-token", json.dumps(record))

    def test_a_zsazsa_record_that_is_no_product_or_story_is_not_returned(self):
        self.enterContext(mock.patch.object(collection_cache, "_build_sources", return_value=[dict(MANUAL)]))
        self.clients["manual-desk"] = _client([_event(PRODUCT, "[zsazsa:pir] PIR-001", ['zsazsa:type="pir"'])])
        answer = search.get_record(PRODUCT)
        self.assertIsNone(answer["record"])
        self.assertEqual(answer["coverage"]["sources_searched"], ["webapp MISP (products)", "manual-desk"])

    def test_a_cve_does_not_match_a_longer_one(self):
        advisory = _event(PRODUCT, "[zsazsa:vea] Patch now", ['zsazsa:ctiproduct="vea"'],
                          reports=[("advisory", "Patch CVE-2026-12345 now.")])
        self.products.search.side_effect = None
        self.products.search.return_value = [advisory]
        self.assertEqual(search.search_products(cve="CVE-2026-1234")["products"], [])
        self.assertEqual(search.search_products(cve="CVE-2026-12345")["total"], 1)

    def test_products_above_the_ceiling_are_counted(self):
        red = _event(OTHER_STORY, "[zsazsa:fia] Secret", ['zsazsa:ctiproduct="flash-intel"', "tlp:red"])
        self.products.search.side_effect = None
        self.products.search.return_value = [self.feed(), red]
        result = search.search_products()
        self.assertEqual([p["uuid"] for p in result["products"]], [PRODUCT])
        self.assertEqual(result["coverage"]["withheld_above_tlp_ceiling"], 1)


class Tools(unittest.TestCase):
    def setUp(self):
        self.record = self.enterContext(mock.patch.object(server.audit, "record"))

    def test_a_refused_caller_gets_an_error_and_nothing_is_searched(self):
        with mock.patch.object(server.access, "caller_email", side_effect=access.AccessDenied("No MISP authkey")), \
                mock.patch.object(server.search, "search_stories") as work, \
                self.assertLogs("mcp_server.server", "WARNING"), self.assertRaises(ToolError):
            server.search_stories(query="ransomware")
        work.assert_not_called()
        self.record.assert_not_called()

    def test_the_audit_entry_has_the_arguments_and_count_not_the_content(self):
        answer = {"total": 1, "stories": [{"title": "Confidential headline"}], "coverage": {}}
        with mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                mock.patch.object(server.search, "search_stories", return_value=answer):
            self.assertEqual(server.search_stories(query="ransomware", limit=10), answer)
        kwargs = self.record.call_args.kwargs
        self.assertEqual((self.record.call_args.args, kwargs["user"]), (("mcp-search-stories", "mcp"), "analyst@example.org"))
        details = json.loads(kwargs["details"])
        self.assertEqual(details, {"arguments": {"query": "ransomware", "limit": 10, "include_rejected": True},
                                   "results": 1})
        self.assertNotIn("Confidential", kwargs["details"])

    def test_leaving_out_rejected_stories_is_in_the_audit_entry(self):
        with mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                mock.patch.object(server.search, "search_stories", return_value={"total": 0, "stories": []}):
            server.search_stories(query="ransomware", include_rejected=False)
        self.assertIs(json.loads(self.record.call_args.kwargs["details"])["arguments"]["include_rejected"], False)

    def test_an_unexpected_failure_is_logged_and_not_passed_on(self):
        with mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                mock.patch.object(server.search, "period_overview", side_effect=RuntimeError("key abc123 leaked")), \
                self.assertLogs("mcp_server.server", "ERROR"), self.assertRaises(ToolError) as raised:
            server.period_overview()
        self.assertNotIn("abc123", str(raised.exception))

    def test_every_tool_is_registered_read_only(self):
        import asyncio
        with mock.patch("mcp.server.mcpserver.server.configure_logging"):
            tools = asyncio.run(server.build_server().list_tools())
        self.assertEqual(sorted(t.name for t in tools),
                         ["get_record", "period_overview", "resolve_entity", "search_products", "search_stories"])
        self.assertTrue(all(t.annotations.read_only_hint for t in tools))


class Links(unittest.TestCase):
    def test_links_point_at_the_zsazsa_pages(self):
        self.assertEqual(search._story_path(STORY, "scraper"), f"/collection/{STORY}?source=scraper")
        self.assertEqual(search._product_path("Flash intel alert", PRODUCT), f"/products/flash-intel/{PRODUCT}")


if __name__ == "__main__":
    unittest.main()
