"""The MCP server (run_mcp.py, mcp_server/): who may ask, what it hands out,
and how it finds products and stories.

A switched off server, or one whose configuration cannot be read, answers
nothing, and the switch is read again on every call. A caller is the MISP user
of the authkey in ZSAZSA_MISP_AUTHKEY, asked of the webapp MISP on every call;
without a key MISP accepts, of a user in the organisation of MISP_WEBAPP_KEY,
a tool answers nothing and does no work.
MCP_MAX_TLP caps what leaves the server: records above it are only counted,
also in the scope counts of a period, and an event without a TLP tag counts as
amber. Article text is found through MISP's event report index, with the
longest word in the request body and the other words checked here, and the
events of the reports read by id. A query word must start a word and a quoted
phrase is kept whole. Every alias of a threat actor is searched, a word once,
and a CVE or a name only matches as a whole word. Another MISP server is only
searched when its "Analyse its events" is on, the consent to its text going to
a model. A story's status is what zsazsa recorded about it, a story record
says why it was set aside, from the analyser's note or the audit log, and a
product names the stories it used. A product's private fields, such as a feed
token, never leave, and get_record returns products and collected stories
only, never another zsazsa record such as a PIR. A record above the ceiling is
counted once, however often it comes up. A failing source is named in the
coverage, and the audit entry of a call has its arguments and number of
results, not its content.

The tools for PIRs and GIRs call zsazsa's API on this host with the caller's
key, and only the tools that write are not marked read-only. The tools for
stakeholders and products are in tests/test_mcp_server_records.py.

MISP is an autospec of PyMISP, the database is temporary, and nothing is sent
over the network: ThroughTheApi hands the server's calls to the API's test
client.

    python -m unittest tests.test_mcp_server
"""

import asyncio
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
from tests import test_api_v1_requirements as api_tests
from webapp import audit, collection_cache, misp_session, misp_store
from webapp.routes import api_v1, api_v1_requirements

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
            words = kwargs["eventinfo"] if isinstance(kwargs["eventinfo"], list) else [kwargs["eventinfo"]]
            found = [e for e in found if any(w.strip("%").lower() in e.info.lower() for w in words)]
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
        self.manual = self.enterContext(mock.patch.object(collection_cache, "_manual_sources", return_value=[]))


class Caller(unittest.TestCase):
    """The key is checked by misp_session.key_user, as the API checks one, and
    its user has to be in the organisation of MISP_WEBAPP_KEY."""

    def setUp(self):
        self.replies = {"service-key": (200, {"User": {"email": "zsazsa@example.org", "org_id": "1"}})}
        self.get = self.enterContext(mock.patch.object(misp_session.requests, "get", side_effect=self.view_me))
        self.enterContext(mock.patch.object(config, "MISP_WEBAPP_KEY", "service-key"))
        self.enterContext(mock.patch.dict(misp_session._records_org, clear=True))

    def view_me(self, url, headers, **_):
        status, body = self.replies.get(headers["Authorization"], (403, {"message": "Authentication failed."}))
        return mock.Mock(status_code=status, json=mock.Mock(return_value=body))

    def answer(self, status=200, body=None):
        self.replies["key"] = (status, body)

    def test_no_key_is_refused_without_asking_misp(self):
        with mock.patch.dict(os.environ, {access.AUTHKEY_ENV: ""}):
            with self.assertRaises(access.AccessDenied):
                access.caller_email()
        self.get.assert_not_called()

    def test_the_key_is_asked_of_the_webapp_misp(self):
        self.replies["secret-key"] = (200, {"User": {"email": "analyst@example.org", "org_id": "1", "disabled": False}})
        with mock.patch.object(config, "MISP_WEBAPP_URL", "https://misp.example/"), \
                mock.patch.object(config, "MISP_WEBAPP_VERIFYCERT", True):
            self.assertEqual(access.caller_email("secret-key"), "analyst@example.org")
        url, kwargs = self.get.call_args_list[0].args[0], self.get.call_args_list[0].kwargs
        self.assertEqual(url, "https://misp.example/users/view/me.json")
        self.assertEqual((kwargs["headers"]["Authorization"], kwargs["verify"]), ("secret-key", True))
        self.assertIn("timeout", kwargs)

    def test_misp_refusing_the_key_or_another_organisation_refuses_the_caller(self):
        for label, status, body in (("refused", 403, {"message": "Authentication failed."}),
                                    ("errors", 200, {"errors": "Invalid key"}),
                                    ("not an object", 200, ["a list"]),
                                    ("disabled", 200, {"User": {"email": "a@example.org", "org_id": "1",
                                                                "disabled": True}}),
                                    ("another organisation", 200, {"User": {"email": "a@example.org", "org_id": "2"}}),
                                    ("no email", 200, {"User": {"email": "", "org_id": "1"}})):
            with self.subTest(label):
                self.answer(status, body)
                with self.assertRaises(access.AccessDenied):
                    access.caller_email("key")

    def test_unreachable_or_failing_misp_refuses_the_caller(self):
        for label, failure in (("unreachable", {"side_effect": requests.ConnectionError("down")}),
                               ("failing", {"return_value": mock.Mock(status_code=502)})):
            with self.subTest(label), mock.patch.object(misp_session.requests, "get", **failure), \
                    self.assertLogs("mcp_server.access", "WARNING"), self.assertRaises(access.AccessDenied):
                access.caller_email("key")

    def test_misp_refusing_zsazsas_own_key_refuses_the_caller(self):
        """The organisation cannot be checked then, so nobody is let in."""
        del self.replies["service-key"]
        self.answer(200, {"User": {"email": "a@example.org", "org_id": "1"}})
        with self.assertLogs("webapp.misp_session", "ERROR"), \
                self.assertRaisesRegex(access.AccessDenied, "organisation"):
            access.caller_email("key")


class TlpCeiling(unittest.TestCase):
    def test_amber_lets_out_amber_and_below_only(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "amber", create=True):
            for tlp, allowed in (("clear", True), ("TLP:GREEN", True), ("tlp:amber", True), ("amber+strict", False),
                                 ("tlp:red", False), ("tlp:purple", False)):
                with self.subTest(tlp):
                    self.assertIs(access.allowed(tlp), allowed)

    def test_a_ceiling_that_names_no_level_fails_closed_and_is_logged_once_a_call(self):
        with mock.patch.object(config, "MCP_MAX_TLP", "purple", create=True), \
                mock.patch.object(config, "MCP_ENABLED", True, create=True), \
                mock.patch.object(access.importlib, "reload"):
            with self.assertLogs("mcp_server.access", "WARNING") as logged:
                access.check_enabled()
            self.assertEqual(len(logged.records), 1)
            with self.assertNoLogs("mcp_server.access"):
                self.assertEqual(access.ceiling(), "clear")
                self.assertFalse(access.allowed("green"))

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

    def test_an_untagged_story_counts_as_amber(self):
        self.enterContext(mock.patch.object(config, "MCP_MAX_TLP", "green"))
        self.clients["scraper"] = _client([_story(STORY, "Ransomware wave")])
        result = search.search_stories(query="ransomware")
        self.assertEqual((result["stories"], result["coverage"]["withheld_above_tlp_ceiling"]), ([], 1))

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
        self.assertEqual(result["coverage"]["sources_failed"], [{"source": "partner", "error": search._FAILED}])
        self.assertEqual(len(result["stories"]), 1)
        # The address of a server behind zsazsa stays in its log.
        self.assertNotIn("partner is down", str(result))

    def test_manual_sources_misp_cannot_list_are_named_as_failed(self):
        """They were left out without a word, so an empty answer read as proof."""
        self.manual.side_effect = RuntimeError("search stopped after page 1")
        self.clients["scraper"] = _client([])
        with self.assertLogs("mcp_server.search", "WARNING"):
            result = search.search_stories(query="ransomware")
        self.assertEqual(result["coverage"]["sources_failed"], [{"source": "manual sources", "error": search._FAILED}])
        self.manual.assert_called_with(strict=True)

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

    def galaxy(self, *synonyms):
        """The webapp MISP knows APT28 with these synonyms."""
        self.products.direct_call.side_effect = lambda url, data=None, *a, **k: (
            [{"GalaxyCluster": {"uuid": "c1", "type": "threat-actor", "value": "APT28",
                                "tag_name": 'misp-galaxy:threat-actor="APT28"',
                                "GalaxyElement": [{"key": "synonyms", "value": s} for s in synonyms]}}]
            if data == {"value": "APT28"} else [])

    def test_an_alias_from_the_galaxy_finds_the_article(self):
        self.galaxy("Forest Blizzard")
        story = _story(STORY, "Phishing in Ukraine", eid="7")
        self.clients["scraper"] = _client([story], [(story, "article", "Attributed to Forest\nBlizzard.")])
        result = search.search_stories(threat_actor="APT28")
        self.assertEqual(result["stories"][0]["matched_on"], ["threat_actor: article text, as Forest Blizzard"])

    def test_every_alias_is_searched_not_only_the_first_ten(self):
        self.galaxy(*[f"Alias{n:02}" for n in range(1, 12)], "Fighting Ursa")
        story = _story(STORY, "Phishing in Ukraine", eid="7")
        self.clients["scraper"] = _client([story], [(story, "article", "Attributed to Fighting Ursa.")])
        result = search.search_stories(threat_actor="APT28")
        self.assertEqual(result["stories"][0]["matched_on"], ["threat_actor: article text, as Fighting Ursa"])
        self.assertEqual(result["coverage"]["notes"], [])

    def test_the_aliases_are_asked_of_misp_as_few_times_as_will_do(self):
        self.galaxy("Group-4127", "Threat Group-4127", "APT 28", "Group 74")
        self.clients["scraper"] = client = _client([])
        search.search_stories(threat_actor="APT28")
        asked = [c.args[1]["value"] for c in client.direct_call.call_args_list]
        # "group-4127" covers "threat group-4127", and names of short words are asked whole.
        self.assertEqual(sorted(asked), ["apt 28", "apt28", "group 74", "group-4127"])
        titles = [c.kwargs["eventinfo"] for c in client.search.call_args_list if "eventinfo" in c.kwargs]
        self.assertEqual(titles, [["%apt28%", "%apt 28%", "%group 74%", "%group-4127%"]])

    def test_names_past_the_limit_are_named_in_the_coverage(self):
        self.galaxy("Sofacy", "BlueDelta", "TA422")
        self.enterContext(mock.patch.object(search, "_NAMES_SEARCHED", 2))
        self.clients["scraper"] = _client([])
        notes = search.search_stories(threat_actor="APT28")["coverage"]["notes"]
        self.assertEqual(notes, ["APT28 has 4 names; the stories were searched for the first 2, not for "
                                 "BlueDelta, TA422."])

    def test_a_product_naming_any_alias_is_found(self):
        self.galaxy(*[f"Alias{n:02}" for n in range(1, 60)], "Fighting Ursa")
        product = _event(PRODUCT, "[zsazsa:fia] Phishing wave", ['zsazsa:ctiproduct="flash-intel"'],
                         reports=[("alert", "Attributed to Fighting Ursa.")])
        self.products.search.side_effect = None
        self.products.search.return_value = [product]
        result = search.search_products(threat_actor="APT28")
        self.assertEqual(result["products"][0]["matched_on"], ["APT28: in text, as Fighting Ursa"])

    def test_a_query_word_starts_a_word_and_a_quoted_phrase_is_kept_whole(self):
        scam = _story(STORY, "Fake merger scams", eid="7")
        ransom = _story(OTHER_STORY, "Healthcare hit", eid="8")
        self.clients["scraper"] = _client([scam, ransom], [
            (scam, "article", "Fighting fraud: costs are reimbursable. Ursa Major is a constellation."),
            (ransom, "article", "A ransomware gang hit a hospital.")])
        found = {q: [s["uuid"] for s in search.search_stories(query=q)["stories"]]
                 for q in ("fighting ursa", '"Fighting Ursa"', "fighting reimburs", "ransom hospital", "ware")}
        self.assertEqual(found, {"fighting ursa": [STORY], '"Fighting Ursa"': [], "fighting reimburs": [STORY],
                                 "ransom hospital": [OTHER_STORY], "ware": []})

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
            audit.init()
            db.log_event(STORY, "Ransomware wave", "feed", "declined", "not relevant", "scraper")
            db.log_event(OTHER_STORY, "Other", "feed", "made", "", "scraper")
            record = search.get_record(STORY, "scraper")["record"]
        self.assertEqual(record["article"], {"text": "The article text.", "cut_short": False})
        self.assertEqual(record["analyser_rejection_note"], "Not relevant to any PIR.")
        self.assertEqual(record["why_set_aside"], "")
        self.assertEqual([(h["outcome"], h["detail"]) for h in record["history"]], [("declined", "not relevant")])

    def why(self, tags, audited=(), reports=()):
        """why_set_aside and analyst_actions of a story with these tags and
        audit entries, as (user, action, details)."""
        self.clients["scraper"] = _client([_story(STORY, "Merger scams", tags, eid="7", reports=reports)])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(config, "DB_FILE", os.path.join(tmp, "test.db")):
            db.init_db()
            audit.init()
            for user, action, details in audited:
                audit.record(action, "misp-event", entity_id=STORY, details=details, user=user)
            audit.record("reject", "misp-event", entity_id=OTHER_STORY, details="", user="someone@example.org")
            record = search.get_record(STORY, "scraper")["record"]
        return record["why_set_aside"], [(a["by"], a["action"]) for a in record["analyst_actions"]]

    def test_a_story_rejected_by_hand_says_who_and_that_no_reason_is_asked(self):
        why, actions = self.why([collection_cache.WORKFLOW_REJECTED_TAG],
                                [("ana@example.org", "tag", 'cti:source="reliable"'),
                                 ("bob@example.org", "reject", "applied " + collection_cache.WORKFLOW_REJECTED_TAG)])
        self.assertRegex(why, r"^Rejected by hand by bob@example.org on \d{4}-\d{2}-\d{2}\. zsazsa does not ask")
        self.assertEqual(actions, [("ana@example.org", "tag"), ("bob@example.org", "reject")])

    def test_a_story_rejected_for_its_title_says_so(self):
        why, _actions = self.why([collection_cache.WORKFLOW_REJECTED_TAG],
                                 [("bob@example.org", "tag", collection_cache.WORKFLOW_REJECTED_TAG)])
        self.assertIn("title matches one of the daily briefing title exclusions", why)

    def test_a_dismissed_story_says_who_dismissed_it(self):
        why, _actions = self.why([collection_cache.dismissed_tag()],
                                 [("bob@example.org", "dismiss", "applied " + collection_cache.dismissed_tag())])
        self.assertTrue(why.startswith("Dismissed by hand by bob@example.org"), why)

    def test_the_analysers_note_comes_before_the_audit_log(self):
        why, _actions = self.why([collection_cache.WORKFLOW_REJECTED_TAG], [("bob@example.org", "reject", "")],
                                 reports=[(collection_cache.REJECTION_PREFIX, "No product wants it.")])
        self.assertEqual(why, "Rejected by the analyser; its reasons are in analyser_rejection_note.")

    def test_a_rejection_nobody_recorded_says_there_is_no_reason(self):
        why, actions = self.why([collection_cache.WORKFLOW_REJECTED_TAG])
        self.assertTrue(why.startswith("No reason recorded"), why)
        self.assertEqual(actions, [])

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

    def test_a_query_word_starts_a_word_in_a_product_too(self):
        alert = _event(PRODUCT, "[zsazsa:fia] Merger scams", ['zsazsa:ctiproduct="flash-intel"'],
                       reports=[("alert", "Costs are reimbursable. Fighting\nUrsa was not involved.")])
        self.products.search.side_effect = None
        self.products.search.return_value = [alert]
        totals = {q: search.search_products(query=q)["total"] for q in ("ursa", "imbursable", '"fighting ursa"')}
        self.assertEqual(totals, {"ursa": 1, "imbursable": 0, '"fighting ursa"': 1})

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
        self.enterContext(mock.patch.object(config, "MCP_ENABLED", True, create=True))
        self.reload = self.enterContext(mock.patch.object(access.importlib, "reload"))

    def test_a_switched_off_server_answers_nothing_and_asks_no_one(self):
        self.reload.side_effect = lambda module: setattr(module, "MCP_ENABLED", False)
        with mock.patch.object(server.access, "caller_email") as caller, \
                mock.patch.object(server.search, "search_products") as work, \
                self.assertLogs("mcp_server.server", "WARNING"), self.assertRaises(ToolError) as raised:
            server.search_products(query="ransomware")
        self.assertIn("switched off", str(raised.exception))
        self.reload.assert_called_once_with(config)
        caller.assert_not_called()
        work.assert_not_called()
        self.record.assert_not_called()

    def test_a_configuration_that_cannot_be_read_refuses(self):
        self.reload.side_effect = SyntaxError("half written")
        with mock.patch.object(server.search, "resolve_entity") as work, \
                self.assertLogs("mcp_server", "ERROR"), self.assertRaises(ToolError):
            server.resolve_entity("APT28")
        work.assert_not_called()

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
        for failure in (RuntimeError("key abc123 leaked"), ValueError("key abc123 leaked")):
            with self.subTest(type(failure).__name__), \
                    mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                    mock.patch.object(server.search, "period_overview", side_effect=failure), \
                    self.assertLogs("mcp_server.server", "ERROR"), self.assertRaises(ToolError) as raised:
                server.period_overview()
            self.assertNotIn("abc123", str(raised.exception))

    def test_a_refused_request_tells_the_client_why(self):
        with mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                self.assertRaises(ToolError) as raised:
            server.search_stories(cve="CVE-26-1")
        self.assertIn("cve must look like CVE-2026-12345", str(raised.exception))
        self.record.assert_not_called()

    def test_only_the_tools_that_write_are_not_read_only(self):
        """A client asks before a tool that is not read-only, going by these hints."""
        tools = {t.name: t.annotations for t in asyncio.run(self.build().list_tools())}
        self.assertEqual({name for name, hints in tools.items() if hints.read_only_hint},
                         {"get_record", "period_overview", "resolve_entity", "search_products", "search_stories",
                          "requirement_options", "find_scope_values", "list_requirements", "get_requirement",
                          "requirement_matches", "export_requirements", "rfi_options", "list_rfis", "get_rfi",
                          "stakeholder_options", "list_stakeholders", "get_stakeholder", "export_stakeholders"})
        changes = {"update_pir", "update_gir", "triage_pir", "delete_requirement", "update_rfi", "triage_rfi",
                   "delete_rfi", "update_stakeholder",
                   "delete_stakeholder", "update_detection_request", "update_campaign_profile",
                   "remove_campaign_source", "update_threat_actor_profile", "delete_product"}
        self.assertEqual({name for name, hints in tools.items() if not hints.read_only_hint},
                         {"create_pir", "create_gir", "import_requirements", "create_rfi", "create_stakeholder",
                          "create_detection_request", "create_campaign_profile", "add_campaign_sources",
                          "create_threat_actor_profile", *changes})
        self.assertEqual({name for name, hints in tools.items() if hints.destructive_hint}, changes)

    def build(self):
        with mock.patch("mcp.server.mcpserver.server.configure_logging"):
            return server.build_server()

    def test_a_field_a_requirement_does_not_have_is_refused_and_not_left_out(self):
        mcp = self.build()
        pir = {"question": "Who?", "intel_level": ["Tactical"], "context": "x"}
        with mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"), \
                mock.patch.object(server.api, "call", return_value={"uuid": STORY}) as call:
            asyncio.run(mcp.call_tool("create_pir", {"pir": pir}))
            call.assert_called_once_with("POST", "/pirs", pir)
            for wrong in ({"sector": ["Energy"]}, {"sub_questions": [{"text": "x", "owner": "Ann"}]}):
                with self.subTest(wrong), self.assertRaises(Exception) as raised:
                    asyncio.run(mcp.call_tool("create_pir", {"pir": {**pir, **wrong}}))
                self.assertIn("not permitted", str(raised.exception))
            call.assert_called_once()


class RequirementCalls(unittest.TestCase):
    """What a requirement tool needs before the API is called, and how it is
    called. ThroughTheApi makes the calls against the API itself."""

    def setUp(self):
        self.enterContext(mock.patch.object(server.audit, "record"))
        self.enterContext(mock.patch.object(access.importlib, "reload"))
        self.enterContext(mock.patch.object(server.access, "caller_email", return_value="analyst@example.org"))
        self.enterContext(mock.patch.dict(os.environ, {access.AUTHKEY_ENV: "key", "ZSAZSA_BIND": "", "ZSAZSA_PORT": ""}))
        self.enterContext(mock.patch.multiple(config, create=True, MCP_ENABLED=True, MCP_MAX_TLP="amber",
                                              API_ENABLED=True, PORT=5000, SSL_ENABLED=False))
        self.request = self.enterContext(mock.patch.object(requests.Session, "request"))
        self.answer(200, b'{"uuid": "x"}')

    def answer(self, status, content):
        reply = requests.Response()
        reply.status_code, reply._content = status, content
        self.request.return_value = reply

    def refused(self, text, call=None):
        with self.assertRaisesRegex(ToolError, text):
            (call or server.requirement_options)()

    def test_it_calls_the_web_application_on_this_host_with_the_analysts_key(self):
        for settings, env, address in (({}, {}, "http://127.0.0.1:5000"),
                                       ({"PORT": 5055, "SSL_ENABLED": True}, {}, "https://127.0.0.1:5055"),
                                       ({}, {"ZSAZSA_BIND": "0.0.0.0", "ZSAZSA_PORT": "5001"}, "http://127.0.0.1:5001"),
                                       ({}, {"ZSAZSA_BIND": "172.17.0.1"}, "http://172.17.0.1:5000"),
                                       ({}, {"ZSAZSA_BIND": "localhost"}, "http://127.0.0.1:5000"),
                                       ({}, {"ZSAZSA_BIND": "::"}, "http://[::1]:5000"),
                                       ({}, {"ZSAZSA_BIND": "fd00::5"}, "http://[fd00::5]:5000")):
            with self.subTest(address), mock.patch.multiple(config, **{"PORT": 5000, **settings}), mock.patch.dict(os.environ, env):
                server.requirement_options()
                self.assertEqual(self.request.call_args.args, ("GET", f"{address}/api/v1/requirements/options"))
        kwargs = self.request.call_args.kwargs
        self.assertEqual((kwargs["headers"], kwargs["allow_redirects"]), ({"Authorization": "key"}, False))

    def test_a_host_name_to_bind_to_is_refused_as_the_key_would_go_unchecked(self):
        # The certificate is not checked, so a name that resolves elsewhere
        # would send the analyst's key to another machine.
        with mock.patch.dict(os.environ, {"ZSAZSA_BIND": "zsazsa.example.org"}):
            self.refused("not an IP address")
        self.request.assert_not_called()

    def test_nothing_is_called_while_the_api_is_off_or_amber_may_not_leave(self):
        with mock.patch.object(config, "API_ENABLED", False):
            self.refused("API is switched off")
        with mock.patch.object(config, "MCP_MAX_TLP", "green"):
            self.refused("TLP:AMBER")
        self.refused("is not a UUID", lambda: server.delete_requirement("pir", "../girs"))
        self.refused("PIRs only", lambda: server.list_requirements("gir", priority="Must have"))
        self.request.assert_not_called()

    def test_an_answer_that_is_not_the_apis_is_a_plain_error(self):
        self.answer(502, b"<html>Bad gateway</html>")
        self.refused("answered 502")
        self.answer(302, b"")
        self.refused("answered 302")
        for failure, text in ((requests.ConnectionError("refused"), "Is it running"),
                              (requests.ReadTimeout("slow"), "look before trying again")):
            with self.subTest(text), self.assertLogs("mcp_server.api", "WARNING"):
                self.request.side_effect = failure
                self.refused(text)


class Links(unittest.TestCase):
    def test_links_point_at_the_zsazsa_pages(self):
        self.assertEqual(search._story_path(STORY, "scraper"), f"/collection/{STORY}?source=scraper")
        self.assertEqual(search._product_path("Flash intel alert", PRODUCT), f"/products/flash-intel/{PRODUCT}")


class ApiOnThisHost:
    """Hands the HTTP calls of the MCP server to the API's test client, which
    the API test case it is mixed into sets up."""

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


class ThroughTheApi(ApiOnThisHost, api_tests.Requirements):
    """The requirement tools of the MCP server, with its HTTP call handed to the API."""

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
            server.create_pir(api_tests.PIR)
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
            return [{"uuid": api_tests.UNKNOWN, "id": 1, "source_id": source, "info": f"Ransomware {source}",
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


if __name__ == "__main__":
    unittest.main()
