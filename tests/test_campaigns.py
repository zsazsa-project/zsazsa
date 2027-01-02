"""Campaign profiles: the record in MISP, its sources and pages.

Runs against a small stand-in for MISP that keeps events, so what a change
leaves in MISP is what is read back. Pins that a source event is never written
to, that a profile's TLP never goes below its strictest source, that an
approved profile is locked until it is reopened, which indicators an approval
writes, where context elements come from, how the AI's proposals are checked,
and that every page and export renders, has its TLP and refuses what it should.

    python -m unittest tests.test_campaigns
"""

import contextlib
import copy
import json
import re
import tempfile
import unittest
import uuid as uuid_lib
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import config
from bs4 import BeautifulSoup
from pymisp import MISPEvent, MISPEventReport, PyMISP

from core import ai_config
from mcp_server import search
from webapp import (article_events, audit, campaign_overview, campaign_sources, campaigns, collection_cache, create_app,
                    job_store, misp_session, misp_store)
from webapp.campaigns import CampaignError
from webapp.routes import campaigns as routes

TAG = 'zsazsa:ctiproduct="campaign-profile"'
A, B, C = (f"{c * 8}-{c * 4}-4{c * 3}-8{c * 3}-{c * 12}" for c in "abc")
ARTICLE = """# New agent framework

Posted on 16 November 2026

The operators used the ARTEX framework against tenants in October.
It called home to evil[.]example and 45.83.122[.]9 and abused CVE-2026-1234.
"""


def fake_misp():
    """A PyMISP that stores events, for the calls zsazsa makes on a record."""
    misp = mock.create_autospec(PyMISP, instance=True)
    misp.events = {}

    def find(ref):
        ref = getattr(ref, "uuid", None) or str(ref)
        return next((e for e in misp.events.values() if ref in (e.uuid, str(e.id))), None)

    def add_event(event, pythonify=False, **_):
        event = copy.deepcopy(event)
        event.id = len(misp.events) + 41
        event.uuid = str(uuid_lib.uuid4())
        event.date = "2026-12-01"
        misp.events[event.uuid] = event
        return copy.deepcopy(event)

    def get_event(ref, pythonify=False, **_):
        event = find(ref)
        return copy.deepcopy(event) if event else {"errors": (404, {"message": "Invalid event"})}

    def add_object(ref, obj, **_):
        find(ref).objects.append(copy.deepcopy(obj))
        return {}

    def update_object(obj, **_):
        for event in misp.events.values():
            for stored in event.objects:
                if stored.uuid == obj.uuid:
                    new = {a.object_relation for a in obj.attributes}
                    stored.attributes = [a for a in stored.attributes if a.object_relation not in new] \
                        + copy.deepcopy(obj.attributes)
        return {}

    def drop(ref, hard=False, **_):
        for event in misp.events.values():
            event.attributes = [a for a in event.attributes if a.uuid != ref]
            for obj in event.objects:
                obj.attributes = [a for a in obj.attributes if a.uuid != ref]
        return {}

    def delete_object(ref, **_):
        for event in misp.events.values():
            event.objects = [o for o in event.objects if o.uuid != ref]
        return {}

    def tag(ref, name, local=False, **_):
        if name not in [t.name for t in find(ref).tags]:
            find(ref).add_tag(name)
        return {}

    def untag(ref, name, **_):
        event = find(ref)
        event.tags = [t for t in event.tags if t.name != name]
        return {}

    def update_event(changed, event_id=None, **_):
        """As MISP: what is sent is stored, and a sharing group needs its id with it."""
        sent = changed["Event"] if isinstance(changed, dict) else changed.to_dict()
        if str(sent.get("distribution")) == "4" and not int(sent.get("sharing_group_id") or 0):
            return {"errors": (403, {"message": "Sharing group chosen as distribution, but none given."})}
        stored = find(event_id or sent["id"])
        for field in ("info", "analysis", "distribution", "sharing_group_id"):
            if sent.get(field) is not None:
                setattr(stored, field, sent[field] if field == "info" else int(sent[field]))
        return {}

    def add_attribute(ref, rows, **_):
        for row in rows:
            row.uuid = str(uuid_lib.uuid4())
            find(ref).attributes.append(copy.deepcopy(row))
        return {"Attribute": rows}

    def update_attribute(changed, **_):
        for event in misp.events.values():
            event.attributes = [copy.deepcopy(changed) if a.uuid == changed.uuid else a for a in event.attributes]
        return {}

    def add_report(ref, report, **_):
        report = copy.deepcopy(report)
        report.id = 1
        find(ref).event_reports.append(report)
        return {}

    def update_report(report, ref, **_):
        for event in misp.events.values():
            for stored in event.event_reports:
                if stored.id == ref:
                    stored.content = report.content
        return {}

    def publish(ref, alert=False, **_):
        find(ref).published = True
        return {"success": True}

    def search(tags=(), page=1, **_):
        return [copy.deepcopy(e) for e in misp.events.values()
                if set(tags) & {t.name for t in e.tags}] if page in (None, 1) else []

    misp.add_event.side_effect, misp.get_event.side_effect = add_event, get_event
    misp.add_object.side_effect, misp.update_object.side_effect = add_object, update_object
    misp.delete_attribute.side_effect, misp.delete_object.side_effect = drop, delete_object
    misp.tag.side_effect, misp.untag.side_effect = tag, untag
    misp.update_event.side_effect, misp.add_attribute.side_effect = update_event, add_attribute
    misp.update_attribute.side_effect = update_attribute
    misp.add_event_report.side_effect, misp.update_event_report.side_effect = add_report, update_report
    misp.publish.side_effect, misp.search.side_effect = publish, search
    misp.delete_event.side_effect = lambda ref, **_: misp.events.pop(find(ref).uuid) and {}
    return misp


def source(uuid, tlp="green", **fields):
    return {"event_uuid": uuid, "source_id": "news", "source_label": "Newsletter", "title": f"Story {uuid[0]}",
            "event_date": "2026-11-21", "tlp": tlp, "context": [], "cves": [], "relevance": "", **fields}


def technique(value="Phishing - T1566"):
    return {"kind": "technique", "value": value, "tag": f'misp-galaxy:mitre-attack-pattern="{value}"'}


def row(value, type_="domain", to_ids=False, origin="article"):
    return {"type": type_, "value": value, "to_ids": to_ids, "origin": origin, "comment": ""}


class CampaignCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.misp = fake_misp()
        for patch in (
            mock.patch.object(config, "DB_FILE", str(self.tmp / "test.db")),
            mock.patch.object(config, "LOG_FILE", str(self.tmp / "test.log")),
            mock.patch.object(config, "TAG_CAMPAIGN", TAG, create=True),
            mock.patch.object(collection_cache, "_DB_FILE", str(self.tmp / "cache.db")),
            mock.patch.object(misp_store, "_misp", return_value=self.misp),
            mock.patch.object(misp_session, "current_user_email", return_value="ana@example.com"),
            mock.patch.object(job_store, "_command", return_value=None),
        ):
            self.enterContext(patch)
        collection_cache.init_db()

    def campaign(self, *sources, title="ARTEX"):
        return campaigns.create(title, sources or (source(A), source(B)))

    def ready(self, **more):
        """A campaign with everything an approval asks for."""
        campaign = self.campaign(source(A, read_at="2026-12-01 10:00", **more), source(B, read_at="2026-12-01 10:00"))
        return campaigns.change(campaign.uuid, {"audience": "SOC"})


class TheRecord(CampaignCase):
    def test_a_campaign_reads_back_as_it_was_made(self):
        campaign = self.campaign(source(A, context=[technique()], cves=["CVE-2026-1234"]), source(B, tlp="clear"))
        self.assertEqual((campaign.cp_id, campaign.title, campaign.review_state), ("CP-00041", "ARTEX", "draft"))
        self.assertEqual([(s.number, s.event_uuid, s.tlp) for s in campaign.sources], [(1, A, "green"), (2, B, "clear")])
        self.assertEqual(campaign.sources[0].context, [technique()])
        self.assertEqual(campaign.sources[0].added_by, "ana@example.com")
        self.assertEqual([c.uuid for c in campaigns.list_campaigns()], [campaign.uuid])
        stored = self.misp.events[campaign.uuid]
        self.assertEqual(stored.info, "[zsazsa:campaign] ARTEX")
        self.assertLessEqual({TAG, "tlp:green", 'workflow:state="draft"', technique()["tag"]}, {t.name for t in stored.tags})
        self.assertEqual(collection_cache.get_campaigns_by_event()[A], [{"uuid": campaign.uuid, "title": "ARTEX"}])

    def test_an_attribution_stored_as_plain_text_is_one_name(self):
        uuid = self.campaign().uuid
        obj = next(o for o in self.misp.events[uuid].objects if o.name == campaigns.OBJECT)
        obj.add_attribute("attribution", value="Sand, Worm", type="text")
        self.assertEqual(campaigns.get_campaign(uuid).attribution, ["Sand, Worm"])
        self.assertEqual(campaigns.change(uuid, {"notes": "x"}).attribution, ["Sand, Worm"])
        stored = next(o for o in self.misp.events[uuid].objects if o.name == campaigns.OBJECT)
        self.assertEqual([a.value for a in stored.get_attributes_by_relation("attribution")], ['["Sand, Worm"]'])

    def test_a_campaign_needs_a_name(self):
        with self.assertRaises(CampaignError):
            campaigns.create("  ", [source(A)])
        self.misp.add_event.assert_not_called()

    def test_a_campaign_that_could_not_be_finished_is_deleted_again(self):
        self.misp.add_object.side_effect = [{}, {"errors": (500, {"message": "no"})}]
        with self.assertRaises(Exception):
            self.campaign()
        self.assertEqual(self.misp.events, {})

    def test_only_campaigns_are_read_changed_or_deleted(self):
        """MISP resolves any event id, so one of another kind is no campaign."""
        other = self.misp.add_event(MISPEvent())
        self.assertIsNone(campaigns.get_campaign(other.uuid))
        for attempt in (lambda: campaigns.change(other.uuid, {"title": "x"}), lambda: campaigns.delete(other.uuid),
                        lambda: campaigns.add_sources(other.uuid, [source(A)])):
            with self.assertRaises(CampaignError):
                attempt()
        self.assertIn(other.uuid, self.misp.events)

    def test_sources_are_added_once_and_a_number_is_not_used_again(self):
        campaign = self.campaign()
        campaign, _gone = campaigns.remove_sources(campaign.uuid, [B])
        campaign, added = campaigns.add_sources(campaign.uuid, [source(A), source(C)])
        self.assertEqual([s["event_uuid"] for s in added], [C])
        self.assertEqual([(s.number, s.event_uuid) for s in campaign.sources], [(1, A), (3, C)])
        self.assertNotIn(B, collection_cache.get_campaigns_by_event())

    def test_the_tlp_is_never_below_that_of_the_strictest_source(self):
        campaign = self.campaign(source(A, tlp="clear"))
        self.assertEqual(campaign.tlp, "clear")
        campaign, _ = campaigns.add_sources(campaign.uuid, [source(B, tlp="amber")])
        self.assertEqual(campaign.tlp, "amber")
        self.assertEqual(campaigns.change(campaign.uuid, {"tlp": "green"}).tlp, "amber")
        self.assertEqual(campaigns.change(campaign.uuid, {"tlp": "red"}).tlp, "red")
        self.assertEqual([t.name for t in self.misp.events[campaign.uuid].tags if t.name.startswith("tlp:")], ["tlp:red"])

    def test_the_relevance_stays_on_the_campaign(self):
        """The analyser acts on the tag of the source event."""
        campaign = self.campaign()
        campaign = campaigns.update_sources(campaign.uuid, {A: {"relevance": "very-high"}})
        self.assertEqual([s.relevance for s in campaign.sources], ["very-high", ""])
        touched = {str(getattr(c.args[0], "uuid", c.args[0])) for c in self.misp.tag.call_args_list}
        self.assertEqual(touched & {A, B}, set())

    def test_a_part_the_ai_drafted_while_the_form_was_open_is_not_lost(self):
        campaign = self.campaign()
        # The form was opened with no summary and with the status as the AI drafted it.
        opened = {"executive_summary": campaigns.digest(""), "current_status": campaigns.digest("Going on.")}
        campaigns.change(campaign.uuid, {"executive_summary": "Drafted.", "current_status": "Going on.",
                                         "ai_sections": ["executive_summary", "current_status"]})
        form = {"title": "ARTEX", "executive_summary": "", "current_status": ""}
        saved = campaigns.save_profile(campaign.uuid, form, opened)
        self.assertEqual((saved.executive_summary, saved.current_status), ("Drafted.", ""))
        self.assertEqual(saved.ai_sections, ["executive_summary"])
        saved = campaigns.save_profile(campaign.uuid, {"executive_summary": "Rewritten."},
                                       {"executive_summary": campaigns.digest("Drafted.")})
        self.assertEqual(saved.ai_sections, [])

    def test_an_ai_draft_that_is_changed_is_an_edited_one_until_it_is_emptied(self):
        uuid = campaigns.change(self.campaign().uuid, {"executive_summary": "Drafted.", "targeting": "Drafted too.",
                                                       "ai_sections": ["executive_summary", "targeting"]}).uuid
        form = {"title": "ARTEX", "executive_summary": "Rewritten.", "targeting": "Drafted too."}
        saved = campaigns.save_profile(uuid, form)
        self.assertEqual((saved.ai_sections, saved.ai_edited), (["targeting"], ["executive_summary"]))
        saved = campaigns.save_profile(uuid, {**form, "executive_summary": "Again."})
        self.assertEqual((saved.ai_sections, saved.ai_edited), (["targeting"], ["executive_summary"]))
        saved = campaigns.save_profile(uuid, {**form, "executive_summary": ""})
        self.assertEqual((saved.ai_sections, saved.ai_edited), (["targeting"], []))


class TheReview(CampaignCase):
    def test_an_approval_needs_an_audience_and_sources_that_were_read(self):
        campaign = self.campaign()
        self.assertIn("audience", campaigns.approval_problem(campaign))
        campaign = campaigns.change(campaign.uuid, {"audience": "SOC"})
        self.assertIn("have not been read", campaigns.approval_problem(campaign))
        with self.assertRaises(CampaignError):
            campaigns.approve(campaign.uuid)
        self.misp.publish.assert_not_called()

    def test_an_approval_writes_the_indicators_that_were_kept(self):
        campaign = self.ready(indicator_count=2, cves=["CVE-2026-1234"])
        collection_cache.set_campaign_indicators(campaign.uuid, A, [row("evil.example"), row("good.example")])
        collection_cache.set_campaign_indicators(campaign.uuid, B, [row("evil.example", to_ids=True, origin="attribute")])
        campaigns.change(campaign.uuid, {"left_out_indicators": ["good.example"]})
        campaign, in_misp, refused = campaigns.approve(campaign.uuid)
        self.assertEqual((campaign.review_state, campaign.approved_by, in_misp, refused), ("approved", "ana@example.com", True, 0))
        self.assertEqual({(a.type, a.value, a.to_ids, a.comment) for a in campaign.attributes}, {
            ("domain", "evil.example", True, "Campaign sources 1, 2"),
            ("vulnerability", "CVE-2026-1234", False, "Campaign sources 1")})
        self.assertIn('workflow:state="complete"', [t.name for t in self.misp.events[campaign.uuid].tags])

    def test_the_indicators_come_back_from_misp_when_the_cache_is_lost(self):
        campaign = self.ready(indicator_count=1)
        collection_cache.set_campaign_indicators(campaign.uuid, A, [row("evil.example")])
        campaigns.approve(campaign.uuid)
        collection_cache.set_campaign_indicators(campaign.uuid, A, [])
        found = campaigns.indicators(campaigns.get_campaign(campaign.uuid))
        self.assertEqual([(i["value"], i["sources"]) for i in found], [("evil.example", [1])])

    def test_a_second_approval_brings_the_stored_indicators_up_to_date(self):
        uuid = self.ready(indicator_count=2).uuid
        collection_cache.set_campaign_indicators(uuid, A, [row("evil.example"), row("old.example")])
        campaigns.approve(uuid)
        self.misp.events[uuid].add_attribute("domain", "by-hand.example", to_ids=False)
        campaigns.reopen(uuid)
        collection_cache.set_campaign_indicators(uuid, A, [row("evil.example", to_ids=True, origin="attribute")])
        campaign, _, _ = campaigns.approve(uuid)
        self.assertEqual({(a.value, a.to_ids) for a in campaign.attributes}, {("evil.example", True), ("by-hand.example", False)})

    def test_a_second_approval_leaves_what_misp_stored_in_its_own_way(self):
        """MISP stores a hash and a domain in lower case, and an analyst may
        have added an indicator of a source by hand."""
        uuid = self.ready(indicator_count=2).uuid
        self.misp.events[uuid].add_attribute("domain", "by-hand.example", to_ids=True, comment="Seen here")
        collection_cache.set_campaign_indicators(uuid, A, [row("AB" * 16, "md5"), row("by-hand.example")])
        campaigns.approve(uuid)
        stored = self.misp.events[uuid].attributes
        self.assertEqual([(a.value, a.comment) for a in stored if a.type == "domain"], [("by-hand.example", "Seen here")])
        md5 = next(a for a in stored if a.type == "md5")
        md5.value = md5.value.lower()
        campaigns.reopen(uuid)
        campaign, _, _ = campaigns.approve(uuid)
        self.assertEqual({a.uuid for a in campaign.attributes}, {a.uuid for a in stored})

    def test_indicators_the_sources_no_longer_have_do_not_come_back(self):
        uuid = self.ready(indicator_count=1).uuid
        collection_cache.set_campaign_indicators(uuid, A, [row("evil.example")])
        campaigns.approve(uuid)
        campaigns.reopen(uuid)
        collection_cache.set_campaign_indicators(uuid, A, [])
        campaign = campaigns.update_sources(uuid, {A: {"indicator_count": 0}})
        self.assertEqual(campaigns.indicators(campaign), [])

    def test_indicators_misp_refuses_are_counted_and_the_rest_is_approved(self):
        uuid = self.ready(indicator_count=2).uuid
        collection_cache.set_campaign_indicators(uuid, A, [row("evil.example"), row("good.example")])
        self.misp.add_attribute.side_effect = lambda ref, rows, **_: {
            "Attribute": rows[:1], "errors": {"attribute_1": {"value": ["not valid"]}}}
        with self.assertLogs(campaigns.logger, "WARNING"):
            campaign, _, refused = campaigns.approve(uuid)
        self.assertEqual((campaign.review_state, refused), ("approved", 1))

    def test_an_approved_campaign_is_locked_until_it_is_reopened(self):
        uuid = self.ready().uuid
        campaigns.approve(uuid)
        for attempt in (lambda: campaigns.change(uuid, {"title": "x"}), lambda: campaigns.add_sources(uuid, [source(C)]),
                        lambda: campaigns.remove_sources(uuid, [A]), lambda: campaigns.delete(uuid),
                        lambda: campaigns.reject(uuid), lambda: campaigns.update_sources(uuid, {A: {"relevance": "low"}}),
                        lambda: campaigns.approve(uuid)):
            with self.assertRaises(CampaignError):
                attempt()
        self.assertEqual(campaigns.reopen(uuid).review_state, "draft")
        with self.assertRaises(CampaignError):
            campaigns.reopen(uuid)
        campaign, _, _ = campaigns.approve(uuid)
        self.assertEqual(campaign.revision, 2)
        self.assertIn("**Update:** 1", campaign_overview.render_markdown(campaign, []))


class TheOverview(CampaignCase):
    def test_the_analysts_own_elements_are_told_apart_from_the_sources(self):
        uuid = self.campaign(source(A, context=[technique()]), source(B, context=[technique()])).uuid
        campaign = campaigns.add_element(uuid, "malware", "ARTEX")
        groups = campaign_overview.context(campaign)
        self.assertEqual([(e["code"], e["name"], e["sources"], e["own"]) for e in groups["technique"]],
                         [("T1566", "Phishing", [1, 2], False)])
        self.assertEqual([(e["name"], e["sources"], e["own"], e["by"]) for e in groups["malware"]],
                         [("ARTEX", [], True, "ana@example.com")])
        with self.assertRaises(CampaignError):
            campaigns.add_element(uuid, "malware", " artex ")

    def test_an_element_of_a_source_is_left_out_and_put_back(self):
        uuid = self.campaign(source(A, context=[technique()])).uuid
        campaign = campaigns.drop_element(uuid, "technique:T1566")
        self.assertEqual(campaign_overview.context(campaign)["technique"], [])
        self.assertEqual([e["key"] for e in campaign_overview.left_out_elements(campaign)], ["technique:T1566"])
        self.assertNotIn(technique()["tag"], [t.name for t in self.misp.events[uuid].tags])
        self.assertEqual(len(campaign_overview.context(campaigns.restore_element(uuid, "technique:T1566"))["technique"]), 1)

    def test_what_each_source_contributes(self):
        campaign = self.campaign(source(A, context=[technique()]), source(B, source_label="MISP-Intern"))
        rows = [{**row("one.example"), "event_uuid": A}, {**row("both.example"), "event_uuid": A},
                {**row("both.example"), "event_uuid": B}]
        found = campaign_overview.contribution(campaign, campaign_overview.merged_indicators(campaign, rows))
        self.assertEqual(found["contributors"], ["Newsletter", "MISP-Intern"])
        self.assertEqual(dict(found["rows"]), {"Sources": [1, 1], "Context elements": [1, 0], "Indicators": [2, 1],
                                               "Only from here": [2, 0]})
        self.assertEqual(found["shared"], 1)

    def test_many_publishers_end_as_others(self):
        sources = [source(f"{i:08d}-0000-4000-8000-000000000000", publisher=f"site{i}.example") for i in range(9)]
        found = campaign_overview.contribution(self.campaign(*sources), [], by="publisher")
        self.assertEqual(len(found["contributors"]), 6)
        self.assertEqual((found["contributors"][-1], found["rows"][0][1][-1]), ("Others", 4))

    def test_observed_and_reported_are_not_mixed(self):
        uuid = self.campaign(source(A, published_date="2026-11-16", observed=[["2026-10-10", "2026-10-27"]]), source(B)).uuid
        when = campaign_overview.activity(campaigns.add_moment(uuid, "2026-08", "", "First use"))
        self.assertEqual((when["first"], when["latest"]), (date(2026, 8, 1), date(2026, 10, 27)))
        self.assertEqual((when["reported_first"], when["reported_last"]), (date(2026, 11, 16), date(2026, 11, 21)))
        self.assertEqual(when["undated"], 1)
        self.assertEqual(sum(b["reported"] for b in when["chart"]), 2)

    def test_a_chart_over_many_years_keeps_the_latest_activity(self):
        # A first_seen of 1970 is common in MISP: an empty timestamp.
        campaign = self.campaign(source(A, observed=[["1970-01-01", "1970-01-01"], ["2026-10-10", "2026-10-12"]]), source(B))
        when = campaign_overview.activity(campaign)
        self.assertEqual(sum(b["reported"] for b in when["chart"]), 2)
        self.assertEqual(when["peak"]["start"], date(2026, 10, 1))
        self.assertLess(len(when["chart"]), 125)
        self.assertEqual([b["label"] for b in when["chart"] if b["label"]], [str(y) for y in range(2017, 2027)])

    def test_a_moment_has_a_real_date_that_is_not_still_to_come(self):
        uuid = self.campaign().uuid
        later = (date.today() + timedelta(days=40)).isoformat()
        for start, end, text in (("", "", "x"), ("last week", "", "x"), ("2026-10-05", "2026-10-01", "x"), (later, "", "x"),
                                 ("2026-W03-1", "", "x"), ("20261001", "", "x"), ("2026-10", "9999-12", "x"), ("2026-10", "", " ")):
            with self.assertRaises(CampaignError, msg=(start, end, text)):
                campaigns.add_moment(uuid, start, end, text)
        self.assertEqual(campaigns.get_campaign(uuid).moments, [])

    def test_a_campaign_without_anything_has_no_chart(self):
        when = campaign_overview.activity(campaigns.create("Empty"))
        self.assertEqual((when["first"], when["chart"]), (None, []))

    def test_the_markdown_has_the_tlp_and_defangs_the_indicators(self):
        campaign = campaigns.change(self.campaign().uuid, {"notes": "for us only", "executive_summary": "Text."})
        found = campaign_overview.merged_indicators(campaign, [{**row("evil.example"), "event_uuid": A}])
        text = campaign_overview.render_markdown(campaign, found)
        self.assertIn("TLP:GREEN", text)
        self.assertIn("evil[.]example", text)
        self.assertIn("\n1 indicator:\n", text)
        self.assertNotIn("for us only", text)


class ReadingASource(CampaignCase):
    def article(self):
        event = MISPEvent()
        event.uuid, event.info, event.date = A, "New agent framework", "2026-11-21"
        event.add_tag("tlp:green")
        event.add_attribute("link", "https://news.example/artex", to_ids=False)
        report = MISPEventReport()
        report.name, report.content = "Article", ARTICLE
        event.event_reports.append(report)
        return event

    def test_an_article_gives_its_date_its_indicators_and_its_cves(self):
        with mock.patch("webapp.article_events._warninglist_hits", return_value={}), \
             mock.patch.object(campaign_sources, "article_blocks", side_effect=lambda e: self.blocks()):
            fields, rows = campaign_sources.read_event(self.article(), is_misp=False)
        self.assertEqual((fields["published_date"], fields["published_origin"]), ("2026-11-16", "text"))
        self.assertEqual((fields["publisher"], fields["tlp"], fields["cves"]), ("news.example", "green", ["CVE-2026-1234"]))
        self.assertEqual({(r["value"], r["to_ids"], r["origin"]) for r in rows},
                         {("evil.example", False, "article"), ("45.83.122.9", False, "article")})

    @staticmethod
    def blocks():
        from core import article_extract
        blocks = article_extract.cut(ARTICLE)
        for b in blocks:
            b["furniture"] = False
        return blocks

    def test_a_misp_event_gives_its_attributes_and_the_dates_it_was_seen(self):
        event = MISPEvent()
        event.uuid, event.info, event.date = B, "Event", "2026-12-17"
        event.add_attribute("ip-dst", "198.51.100.9", to_ids=True, first_seen="2026-10-10", last_seen="2026-10-12")
        event.add_attribute("comment", "a note", to_ids=False)
        fields, rows = campaign_sources.read_event(event, is_misp=True)
        self.assertEqual([(r["value"], r["to_ids"], r["origin"]) for r in rows], [("198.51.100.9", True, "attribute")])
        self.assertEqual((fields["published_date"], fields["observed"]), ("2026-12-17", [["2026-10-10", "2026-10-12"]]))

    def test_a_value_an_event_has_twice_keeps_to_ids_when_either_has_it_on(self):
        event = MISPEvent()
        event.uuid, event.info, event.date = B, "Event", "2026-12-17"
        event.add_attribute("domain", "evil.example", to_ids=True)
        event.add_object(name="domain-ip").add_attribute("domain", "evil.example", to_ids=False)
        _read, rows = campaign_sources.read_event(event, is_misp=True)
        self.assertEqual([(r["value"], r["to_ids"]) for r in rows], [("evil.example", True)])

    def test_an_article_extracted_to_an_event_brings_the_elements_of_both(self):
        extraction = MISPEvent()
        extraction.add_attribute("domain", "evil.example", to_ids=True).add_tag(technique()["tag"])
        extraction.add_attribute("vulnerability", "CVE-2026-9999", to_ids=False)
        with mock.patch("webapp.article_events._warninglist_hits", return_value={}), \
             mock.patch.object(campaign_sources, "article_blocks", side_effect=lambda e: self.blocks()):
            fields, rows = campaign_sources.read_event(self.article(), is_misp=False, extraction=extraction)
        self.assertEqual({(r["value"], r["to_ids"], r["origin"]) for r in rows},
                         {("evil.example", True, "attribute"), ("45.83.122.9", False, "article")})
        self.assertEqual((fields["context"], fields["cves"]), ([technique()], ["CVE-2026-9999", "CVE-2026-1234"]))

    def test_the_uuids_a_misp_collection_needs_are_read_too(self):
        event, extraction = MISPEvent(), MISPEvent()
        cluster = {"uuid": C, "value": "Phishing", "tag_name": technique()["tag"], "type": "mitre-attack-pattern"}
        event.from_dict(uuid=A, info="Event", date="2026-12-17", Tag=[{"name": technique()["tag"]}], Galaxy=[{
            "uuid": B, "name": "Attack Pattern", "type": "mitre-attack-pattern", "GalaxyCluster": [cluster]}])
        mine = event.add_attribute("ip-dst", "198.51.100.9", to_ids=True)
        drafted = extraction.add_attribute("domain", "evil.example", to_ids=True)
        for address, expected in (("https://misp.example/", drafted.uuid), ("https://other.example", "")):
            with mock.patch.object(config, "MISP_WEBAPP_URL", "https://misp.example"), \
                 mock.patch.object(config, "MISP_URL", address, create=True):
                fields, rows = campaign_sources.read_event(event, is_misp=False, extraction=extraction)
            self.assertEqual(fields["context"], [{**technique(), "uuid": C}])
            self.assertEqual([r["uuid"] for r in rows], [mine.uuid, expected])

    def test_a_source_that_cannot_be_read_keeps_what_was_stored(self):
        campaign = self.campaign(source(A, context=[technique()]), source(B, published_date="2026-11-01",
                                                                         published_origin="analyst"))
        read = {"title": "Story b", "published_date": "2026-11-05", "published_origin": "text", "read_at": "now", "cves": [],
                "source_reliability": ""}

        def fetch(s):
            return (None, False, "gone") if s.event_uuid == A else (MISPEvent(), False, "")

        with mock.patch.object(campaign_sources, "_fetch", side_effect=fetch), \
             mock.patch.object(campaign_sources, "read_event", return_value=(read, [row("evil.example")])), \
             mock.patch.object(campaign_sources, "_extraction", return_value=None), \
             self.assertLogs(campaign_sources.logger, "WARNING"):
            self.assertEqual(campaign_sources.read_sources(campaign.uuid), "1 source read, 1 could not be read")
        first, second = campaigns.get_campaign(campaign.uuid).sources
        self.assertEqual((first.read_error, first.context), ("gone", [technique()]))
        self.assertEqual((second.read_at, second.published_date), ("now", "2026-11-01"))

    def read(self, uuid, during=lambda source: None):
        """Read the sources of a campaign, each with one indicator named after
        it, with ``during`` run while one is read."""
        def fetch(s):
            during(s)
            event = MISPEvent()
            event.info = s.event_uuid[0]
            return event, False, ""

        def read_event(event, is_misp, extraction):
            return {"read_at": "now", "cves": [], "indicator_count": 1, "published_date": "2026-11-05",
                    "published_origin": "text", "source_reliability": ""}, [row(f"{event.info}.example")]

        with mock.patch.object(campaign_sources, "_fetch", side_effect=fetch), \
             mock.patch.object(campaign_sources, "read_event", side_effect=read_event):
            return campaign_sources.read_sources(uuid, {A})

    def cached(self, uuid):
        return {r["value"] for r in collection_cache.get_campaign_indicators(uuid)}

    def test_a_source_removed_while_it_is_read_leaves_no_indicators(self):
        uuid = self.campaign(source(A), source(B, read_at="now")).uuid
        self.read(uuid, lambda s: campaigns.remove_sources(uuid, [s.event_uuid]))
        self.assertEqual([s.event_uuid for s in campaigns.get_campaign(uuid).sources], [B])
        self.assertEqual(self.cached(uuid), set())

    def test_a_publication_date_filled_in_while_the_source_is_read_stays(self):
        uuid = self.campaign(source(A)).uuid
        day = {"published_date": "2026-11-01", "published_origin": "analyst"}
        self.read(uuid, lambda s: campaigns.change_source(uuid, A, day))
        read = campaigns.get_campaign(uuid).sources[0]
        self.assertEqual((read.read_at, read.published_date, read.published_origin), ("now", "2026-11-01", "analyst"))
        nothing = {"published_date": "", "published_origin": ""}
        campaign = campaigns.update_sources(uuid, {A: {"read_at": "later", **nothing}})
        self.assertEqual(campaign.sources[0].published_date, "2026-11-01", "a reading that found no date")
        campaign = campaigns.change_source(uuid, A, nothing)
        self.assertEqual(campaign.sources[0].published_date, "", "the analyst took it away")

    def test_a_server_that_fails_costs_the_ai_only_its_own_source(self):
        campaign = self.campaign(source(A, source_id="partner"), source(B))
        version = mock.PropertyMock(side_effect=ConnectionError("timed out"))
        failing = mock.create_autospec(PyMISP, instance=True)
        type(failing).misp_instance_version = version
        failing.get_event.side_effect = failing.search.side_effect = ConnectionError("timed out")
        working = mock.create_autospec(PyMISP, instance=True)
        working.misp_instance_version = {"version": "2.5.44"}
        event = MISPEvent()
        event.info = "Panels"
        event.add_attribute("domain", "evil.example", to_ids=True)
        working.get_event.return_value = event
        servers = [{"id": "partner", "label": "Partner MISP", "url": "https://partner.example", "api_key": "k"},
                   {"id": "news", "label": "Newsletter", "url": "https://news.example/", "api_key": "k"}]
        with mock.patch.object(config, "MISP_SERVERS", servers), \
             mock.patch.object(misp_store, "list_collection_sources", return_value=[]), \
             mock.patch("webapp.routes.data_collection.PyMISP",
                        side_effect=lambda url, *a, **k: failing if "partner" in url else working), \
             self.assertLogs(campaign_sources.logger, "WARNING"):
            texts = campaign_sources.source_texts(campaign)
        self.assertEqual([s.event_uuid for s, _text in texts], [B])
        self.assertIn("evil.example", texts[0][1])
        self.assertEqual(collection_cache.get_misp_versions(), {"https://news.example": "2.5.44"})

    def test_reading_for_a_campaign_that_was_approved_meanwhile_changes_nothing(self):
        uuid = self.ready().uuid
        with self.assertRaises(CampaignError):
            self.read(uuid, lambda s: campaigns.approve(uuid))
        self.assertEqual(self.cached(uuid), set())

    def test_a_source_added_while_the_others_are_read_is_read_too(self):
        uuid = self.campaign(source(A)).uuid
        self.assertEqual(self.read(uuid, lambda s: campaigns.add_sources(uuid, [source(B)])), "2 sources read")
        self.assertEqual(self.cached(uuid), {"a.example", "b.example"})
        self.assertEqual(campaigns.unread_sources(campaigns.get_campaign(uuid)), [])

    def test_only_events_on_data_collection_can_be_added(self):
        collection_cache.insert_event({"source_id": "news", "uuid": A, "event_id": "1", "info": "Story", "date": "2026-11-21",
                                       "tags": ["tlp:green", 'cti-evaluation:relevance="high"'], "galaxy_names": []})
        with mock.patch.object(misp_store, "list_collection_sources", return_value=[]):
            found, unknown = campaign_sources.from_cache([(A, "news"), (B, "news"), (A, "other")])
        self.assertEqual([(s["event_uuid"], s["tlp"], s["relevance"]) for s in found], [(A, "green", "high")])
        self.assertEqual(len(unknown), 2)

    def test_a_source_is_rated_as_a_threat_landscape_report_rates_it(self):
        """Only the report fell back on the rating of the collection source, so
        one event read B there and had no rating in a campaign."""
        isac = collection_cache.manual_source_id("isac")
        for uuid, tags in ((A, []), (B, ['admiralty-scale:source-reliability="a"'])):
            collection_cache.insert_event({"source_id": isac, "uuid": uuid, "event_id": "1", "info": "Story",
                                           "date": "2026-11-21", "tags": tags, "galaxy_names": [],
                                           "vulnerability_ids": ["cve-2026-1234"]})
        sources = [SimpleNamespace(name="isac", source_reliability="C")]
        with mock.patch.object(misp_store, "list_collection_sources", return_value=sources):
            found, _unknown = campaign_sources.from_cache([(A, isac), (B, isac)])
        self.assertEqual([(s["source_reliability"], s["cves"]) for s in found],
                         [("C", ["CVE-2026-1234"]), ("A", ["CVE-2026-1234"])], "the event's own rating comes first")

    def test_reading_a_source_keeps_the_rating_of_its_collection_source(self):
        """Reading took the rating from the event's tags alone, so a source
        rated by its collection source lost it once it was read."""
        isac = collection_cache.manual_source_id("isac")
        plain, rated = MISPEvent(), MISPEvent()
        for event in (plain, rated):
            event.info, event.date = "Story", "2026-11-21"
        rated.add_tag('admiralty-scale:source-reliability="a"')
        uuid = self.campaign(source(A, source_id=isac, source_reliability="C"),
                             source(B, source_id=isac, source_reliability="C")).uuid
        sources = [SimpleNamespace(name="isac", source_reliability="C")]
        with mock.patch.object(misp_store, "list_collection_sources", return_value=sources), \
             mock.patch.object(campaign_sources, "_fetch",
                               side_effect=lambda s: (rated if s.event_uuid == B else plain, False, "")), \
             mock.patch.object(campaign_sources, "_extraction", return_value=None), \
             mock.patch.object(campaign_sources, "article_blocks", return_value=[]), \
             mock.patch("webapp.article_events._warninglist_hits", return_value={}):
            campaign_sources.read_sources(uuid)
        self.assertEqual([(s.source_reliability, s.read_error) for s in campaigns.get_campaign(uuid).sources],
                         [("C", ""), ("A", "")], "the event's own rating comes first")

    def test_events_that_share_something_are_suggested_until_dismissed(self):
        """A shared indicator counts more than a CVE, unless it was left out."""
        campaign = self.campaign(source(A, cves=["CVE-2026-1234"]))
        for uuid, cves in ((A, ["CVE-2026-1234"]), (B, ["CVE-2026-1234"]), (C, [])):
            collection_cache.insert_event({"source_id": "news", "uuid": uuid, "event_id": "1", "info": "Story",
                                           "date": "2026-11-21", "tags": [], "galaxy_names": [], "vulnerability_ids": cves})
        with collection_cache._db() as conn:
            collection_cache._insert_indicators(conn, [{"source_id": "news", "uuid": C, "indicators": [
                {"uuid": "i", "type": "domain", "value": "evil.example", "timestamp": 0}]}], 0)
        collection_cache.set_campaign_indicators(campaign.uuid, A, [row("evil.example")])
        self.enterContext(mock.patch.object(collection_cache, "cached_source_ids", return_value=["news"]))
        self.assertEqual([(s["uuid"], s["why"]) for s in campaign_sources.suggestions(campaign)],
                         [(C, "1 indicator"), (B, "CVE-2026-1234")])
        campaign = campaigns.change(campaign.uuid, {"left_out_indicators": ["evil.example"]})
        self.assertEqual([s["uuid"] for s in campaign_sources.suggestions(campaign)], [B])
        campaign = campaigns.change(campaign.uuid, {"dismissed_events": [B]})
        self.assertEqual(campaign_sources.suggestions(campaign), [])

    def test_shared_indicators_are_found_without_comparing_every_pair(self):
        """The Sources tab asks for them, and a cache can have 200,000."""
        many = [{"uuid": f"i{n}", "type": "domain", "value": f"h{n}.example", "timestamp": 0} for n in range(2000)]
        with collection_cache._db() as conn:
            collection_cache._insert_indicators(conn, [{"source_id": "news", "uuid": C, "indicators": many}], 0)
        collection_cache.set_campaign_indicators("x", A, [row(f"h{n}.example") for n in range(500)])
        steps, connect = [], collection_cache._db

        @contextlib.contextmanager
        def counted():
            with connect() as conn:
                conn.set_progress_handler(lambda: steps.append(1), 1000)
                yield conn

        with mock.patch.object(collection_cache, "_db", counted):
            found = collection_cache.campaign_indicator_matches("x")
        self.assertEqual(len(found[C]), 500)
        self.assertLess(len(steps), 500)


class WhatTheAiMakes(CampaignCase):
    GALAXIES = {misp_store.GALAXY_MITRE_ATTACK: {"Phishing - T1566": technique()["tag"]},
                article_events.GALAXY_MITRE_TOOL: {"Cobalt Strike - S0154": "cs"},
                article_events.GALAXY_MALPEDIA: {"Lumma": "lumma"}}

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(misp_store, "_galaxy_tag_map", side_effect=lambda g: self.GALAXIES.get(g, {})))

    def test_a_proposal_needs_a_sentence_that_is_in_its_source(self):
        campaign = self.campaign()
        texts = [(campaign.sources[0], "The operators used the ARTEX framework against tenants in October.")]
        quote = "operators used the ARTEX framework"
        answer = {"elements": [
            {"kind": "malware", "value": "ARTEX", "source": 1, "quote": quote},
            {"kind": "malware", "value": "Cobalt Strike", "source": 1, "quote": quote},
            {"kind": "malware", "value": "Mimikatz", "source": 1, "quote": "they ran Mimikatz on every host"},
            {"kind": "malware", "value": "ARTEX", "source": 2, "quote": quote},
            {"kind": "technique", "value": "T9999", "source": 1, "quote": quote},
            {"kind": "technique", "value": "T1566", "source": 1, "quote": quote}, "nonsense"],
            "moments": [{"start": "2026-10", "end": "", "text": "Used against tenants", "source": 1, "quote": quote},
                        {"start": "last year", "text": "x", "source": 1, "quote": quote}]}
        found = campaign_sources.check_proposals(answer, campaign, texts)
        self.assertEqual([p.get("value") or p["start"] for p in found], ["ARTEX", "Phishing - T1566", "2026-10"])

    def test_a_source_number_may_be_text_and_nonsense_is_passed_over(self):
        campaign = self.campaign()
        quote = "operators used the ARTEX framework"
        texts = [(campaign.sources[0], f"The {quote} against tenants.")]

        def found(*elements):
            return [p["source"] for p in campaign_sources.check_proposals({"elements": list(elements)}, campaign, texts)]

        good = {"kind": "malware", "value": "ARTEX", "quote": quote}
        for number in (1, "1", "[1]"):
            self.assertEqual(found({**good, "source": number}), [1], number)
        for number in (None, "", {"n": 1}, "1 and 2", 9):
            self.assertEqual(found({**good, "source": number}), [], number)
        self.assertEqual(found({**good, "source": 1, "kind": ["malware"]}, {**good, "source": 1, "kind": None}), [])
        self.assertEqual(campaign_sources.check_proposals({"elements": None, "moments": "x"}, campaign, texts), [])

    def test_a_name_has_to_be_a_word_of_the_sentence(self):
        campaign = self.campaign()
        text = "The operators dropped Cobalt Strike, then the Lumma stealer, on the hosts of APT19 victims."
        found = campaign_sources.check_proposals({"elements": [
            {"kind": kind, "value": value, "source": 1, "quote": quote} for kind, value, quote in (
                ("malware", "RAT", text), ("actor", "APT1", text), ("malware", "Lumma", "the Lumma stealer"),
                ("malware", "Cobalt Strike", text), ("malware", "Lumma stealer", text))]},
            campaign, [(campaign.sources[0], text)])
        self.assertEqual([(p["value"], p["tag"]) for p in found], [("Cobalt Strike", "cs"), ("Lumma", "lumma")])

    def test_a_drafted_part_that_is_no_text_is_not_stored(self):
        uuid = self.campaign().uuid
        sources = campaigns.get_campaign(uuid).sources
        answer = {"executive_summary": {"text": "x"}, "recommendations": ["Block it [1]", "Patch"], "targeting": None}
        with mock.patch.object(campaign_sources, "source_texts", return_value=[(sources[0], "text")]), \
             mock.patch.object(campaign_sources, "_organisation", return_value=""), \
             mock.patch("analyser.llm.draft_campaign", return_value=answer):
            parts = {"executive_summary", "recommendations", "targeting"}
            self.assertIn("Drafted: top recommendations.", campaign_sources.draft_parts(uuid, None, parts))
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.executive_summary, campaign.targeting), ("", ""))
        self.assertEqual(campaign.recommendations, "- Block it [1]\n- Patch")

    def test_a_draft_writes_only_the_parts_asked_and_cites_only_real_sources(self):
        uuid = campaigns.change(self.campaign().uuid, {"scope_scale": "Mine."}).uuid
        campaign = campaigns.get_campaign(uuid)
        answer = {"executive_summary": "Groups use it. [1] [7]", "scope_scale": "Other."}
        with mock.patch.object(campaign_sources, "source_texts", return_value=[(campaign.sources[0], "text")]), \
             mock.patch.object(campaign_sources, "_organisation", return_value=""), \
             mock.patch("analyser.llm.draft_campaign", return_value=answer) as asked:
            campaign_sources.draft_parts(uuid, None, {"executive_summary"})
            with self.assertRaises(CampaignError):
                campaign_sources.draft_parts(uuid, None, set())
        self.assertEqual(asked.call_count, 1)
        self.assertNotIn("scope_scale", asked.call_args.args[1])
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.executive_summary, campaign.scope_scale), ("Groups use it. [1]", "Mine."))
        self.assertEqual(campaign.ai_sections, ["executive_summary"])

    def test_the_sources_share_the_text_by_their_relevance(self):
        campaign = self.campaign(source(A, relevance="very-high"), source(B, relevance="low"), source(C))
        letters = {A: "a", B: "b", C: "c"}
        with mock.patch.object(campaign_sources, "_AI_CHARS", 12_000), \
             mock.patch.object(campaign_sources, "_fetch", side_effect=lambda s: (s.event_uuid, False, "")), \
             mock.patch.object(campaign_sources, "article_blocks",
                               side_effect=lambda uuid: [{"text": letters[uuid] * 20_000, "furniture": False}]):
            texts = campaign_sources.source_texts(campaign)
        # Very high counts 5, not rated 3 and low 2, each of what the ones before it left.
        self.assertEqual([(s.event_uuid, len(text)) for s, text in texts], [(A, 6000), (C, 3600), (B, 2400)])
        material = campaign_sources._material(texts)
        self.assertIn("Relevance to the campaign: very high", material)
        self.assertIn("Relevance to the campaign: not rated", material)

    def test_a_part_with_text_is_drafted_again_unless_it_changes_meanwhile(self):
        uuid = campaigns.change(self.campaign().uuid, {"executive_summary": "Old draft.", "scope_scale": "Old scope.",
                                                       "ai_edited": ["executive_summary"]}).uuid
        campaign = campaigns.get_campaign(uuid)

        def answer(*_args):
            campaigns.change(uuid, {"scope_scale": "Mine."})
            return {"executive_summary": "New summary. [1]", "scope_scale": "New scope. [1]"}

        with mock.patch.object(campaign_sources, "source_texts", return_value=[(campaign.sources[0], "text")]), \
             mock.patch.object(campaign_sources, "_organisation", return_value=""), \
             mock.patch("analyser.llm.draft_campaign", side_effect=answer) as asked:
            campaign_sources.draft_parts(uuid, None, {"executive_summary", "scope_scale"})
        self.assertEqual(asked.call_args.args[1], ["executive_summary", "scope_scale"])
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.executive_summary, campaign.scope_scale), ("New summary. [1]", "Mine."))
        self.assertEqual((campaign.ai_sections, campaign.ai_edited), (["executive_summary"], []))


class PageCase(CampaignCase):
    """The app with everything around the campaign pages stood in for."""

    def setUp(self):
        super().setUp()
        for patch in (
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch("webapp._setup_file_logging"),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(audit, "latest_notify_status", return_value=None),
            mock.patch.object(misp_store, "recipient_preview", return_value=[]),
            mock.patch.object(misp_store, "list_selectable_pirs", return_value=[]),
            mock.patch.object(misp_store, "list_product_feedback", return_value=[]),
            mock.patch.object(misp_store, "list_fias", return_value=[]),
            mock.patch.object(misp_store, "list_veas", return_value=[]),
            mock.patch.object(misp_store, "_galaxy_tag_map", return_value={}),
        ):
            self.enterContext(patch)
        self.recorded = self.enterContext(mock.patch.object(audit, "record"))
        self.reviews = self.enterContext(mock.patch.object(audit, "record_review"))
        self.deliver = self.enterContext(mock.patch.object(routes, "_start_delivery"))
        self.reading = self.enterContext(mock.patch.object(campaign_sources, "start_reading"))
        self.can_publish = self.enterContext(mock.patch.object(misp_session, "current_user_can_publish", return_value=True))
        app = create_app()
        app.testing = True
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = "test-token"

    def page(self, path):
        response = self.client.get(f"/products/campaigns/{path}", headers={"X-Forwarded-Prefix": "/zsazsa"})
        self.assertEqual(response.status_code, 200, path)
        return BeautifulSoup(response.data, "html.parser")

    def post(self, path, data=None, **kwargs):
        if "json" in kwargs:
            return self.client.post(f"/products/campaigns/{path}", headers={"X-CSRF-Token": "test-token"}, **kwargs)
        return self.client.post(f"/products/campaigns/{path}", data={"csrf_token": "test-token", **(data or {})}, **kwargs)

    def full(self):
        uuid = self.ready(context=[technique()], cves=["CVE-2026-1234"], indicator_count=2, published_date="2026-11-16",
                          url="https://news.example/a", relevance="high").uuid
        collection_cache.set_campaign_indicators(uuid, A, [row("evil.example"), row("good.example")])
        campaigns.add_element(uuid, "malware", "<b>ARTEX</b>")
        campaigns.add_moment(uuid, "2026-10", "", "Used against tenants", 1)
        collection_cache.replace_campaign_proposals(uuid, [
            {"what": "element", "kind": "actor", "value": "Storm-0940", "tag": "", "source": 1, "quote": "by Storm-0940"},
            {"what": "moment", "start": "2026-09-01", "end": "", "text": "First seen", "source": 2, "quote": "on 1 September"}])
        return campaigns.change(uuid, {"executive_summary": "**Bold** <script>x</script>", "ai_sections": ["executive_summary"]}).uuid


class TheTitle(PageCase):
    """Changing the title of a campaign, shared with a sharing group or not."""

    def setUp(self):
        super().setUp()
        self.uuid = self.campaign().uuid
        self.stored = self.misp.events[self.uuid]
        self.stored.distribution, self.stored.sharing_group_id = 4, 7

    def record(self):
        return next(o for o in self.stored.objects if o.name == campaigns.OBJECT)

    def titles(self):
        """The title of the MISP event and that of the profile in it."""
        return self.stored.info, self.record().get_attributes_by_relation("title")[0].value

    def save(self, **changes):
        """The page after posting the profile form."""
        reply = self.post(f"{self.uuid}/profile", {
            "title": "ARTEX", "status": campaigns.STATUSES[0], "tlp": "green", "analysis": campaigns.ANALYSIS[0],
            **changes}, follow_redirects=True)
        self.assertEqual(reply.status_code, 200)
        return " ".join(BeautifulSoup(reply.data, "html.parser").get_text(" ").split())

    def test_a_shared_campaign_gets_a_new_title_and_stays_shared_as_it_was(self):
        self.assertIn("CP-00041 saved.", self.save(title="Renamed", analysis=campaigns.ANALYSIS[1]))
        self.assertEqual(self.titles(), ("[zsazsa:campaign] Renamed", "Renamed"))
        self.assertEqual((self.stored.distribution, self.stored.sharing_group_id, self.stored.analysis), (4, 7, 1))

    def test_a_change_of_title_does_not_say_who_it_is_shared_with(self):
        """What was read may have been narrowed in MISP since: sending it back would undo that."""
        for distribution in (1, 4):
            self.stored.distribution = distribution
            campaigns.change(self.uuid, {"title": f"Renamed {distribution}"})
            sent = self.misp.update_event.call_args.args[0].to_dict()
            self.assertFalse({"distribution", "sharing_group_id"} & set(sent), sent)

    def test_a_title_misp_refuses_leaves_the_campaign_as_it_was(self):
        self.misp.update_event.side_effect = lambda *_a, **_k: {"errors": (403, {"message": "no"})}
        with self.assertLogs(routes.logger, "ERROR"):
            page = self.save(title="Renamed", tlp="amber")
        self.assertIn("Could not save the campaign: update the campaign profile", page)
        self.assertEqual(self.titles(), ("[zsazsa:campaign] ARTEX", "ARTEX"))
        self.assertIn("tlp:green", {t.name for t in self.stored.tags})

    def test_a_later_step_misp_refuses_says_what_was_saved(self):
        self.misp.update_object.side_effect = lambda *_a, **_k: {"errors": (403, {"message": "no"})}
        with self.assertLogs(routes.logger, "ERROR"):
            page = self.save(title="Renamed")
        self.assertIn("Saved: the title and analysis of its MISP event. Not saved, or only in part: the fields of the "
                      "profile, the TLP tag, the review state, the context tags, the report.", page)
        self.assertEqual(self.titles(), ("[zsazsa:campaign] Renamed", "ARTEX"))

    def test_saving_repairs_a_campaign_that_was_left_half_renamed(self):
        self.record().get_attributes_by_relation("title")[0].value = "Renamed"
        self.save(title="Renamed")
        self.assertEqual(self.titles(), ("[zsazsa:campaign] Renamed", "Renamed"))


class ThePages(PageCase):
    def test_every_tab_renders_with_the_tlp_and_no_raw_text(self):
        uuid = self.full()
        for state in ("draft", "approved"):
            if state == "approved":
                campaigns.approve(uuid)
            for path in (uuid, f"{uuid}/sources", f"{uuid}/sources?by=publisher", f"{uuid}/evidence",
                         f"{uuid}/evidence?show=shared", f"{uuid}/evidence?q=evil", f"{uuid}/profile", "", f"{uuid}/links"):
                page = self.page(path)
                self.assertFalse(page.find("script", string="x"), path)
                if not path.endswith("links"):
                    self.assertIn("TLP:GREEN", page.get_text(), path)
                    self.assertFalse(page.find("b", string="ARTEX"), path)
            forms = {f.get("action") for f in self.page(f"{uuid}/evidence").find_all("form", method="post")}
            changing = [a for a in forms if a and any(p in a for p in ("/context/", "/moments/", "/read", "/ai/"))]
            self.assertEqual(bool(changing), state == "draft")

    def test_the_timeline_is_kept_on_the_overview(self):
        uuid = self.full()
        overview, evidence = self.page(uuid), self.page(f"{uuid}/evidence")
        activity = overview.find(id="activity")
        self.assertIn("Used against tenants", activity.get_text())
        self.assertIn("First seen", activity.get_text())
        self.assertTrue(activity.find("form", action=re.compile("/moments/add$")))
        self.assertFalse(evidence.find("form", action=re.compile("/moments/")))
        self.assertIn("Storm-0940", evidence.find(class_="cp-proposal").get_text())
        response = self.post(f"{uuid}/moments/add", {"start": "2026-11", "text": "Again"})
        self.assertTrue(response.location.endswith(f"/{uuid}#activity"), response.location)

    def test_the_matrix_numbers_its_sources_and_the_legend_names_them(self):
        uuid = self.full()
        page, sources = self.page(f"{uuid}/evidence"), campaigns.get_campaign(uuid).sources
        heads = [th.get_text(" ", strip=True) for th in page.select(".cp-matrix thead th.x")]
        self.assertEqual(heads, [str(s.number) for s in sources])
        legend = [li.get_text(" ", strip=True) for li in page.select(".cp-legend li")]
        self.assertEqual(len(legend), len(sources))
        for line, s in zip(legend, sources):
            self.assertIn(s.title, line)

    def test_the_picker_searches_the_galaxies_and_knows_what_is_in(self):
        uuid = self.full()
        galaxies = {misp_store.GALAXY_THREAT_ACTOR: {"APT28": "a", "Blue APT": "b"},
                    article_events.GALAXY_INTRUSION_SET: {"APT28 - G0007": "c", "apt1 - G0006": "d"}}
        with mock.patch.object(misp_store, "_galaxy_tag_map", side_effect=lambda g: galaxies.get(g, {})):
            items = self.client.get("/products/campaigns/galaxy?kind=actor&q=apt").get_json()["items"]
            self.post(f"{uuid}/context/add", {"kind": "actor", "value": ["apt1"]})
        self.assertEqual([i["value"] for i in items], ["apt1", "APT28", "Blue APT"])
        self.assertEqual(campaigns.get_campaign(uuid).context[-1]["tag"], "d")
        self.assertEqual(self.client.get("/products/campaigns/galaxy?kind=tlp").status_code, 400)
        has = json.loads(self.page(f"{uuid}/evidence").find(id="cp-has").string)
        self.assertIn({"key": campaign_overview.element_key("malware", "<b>ARTEX</b>"), "value": "<b>ARTEX</b>"}, has["malware"])

    def test_the_origin_says_who_added_an_element_and_where_it_was_read(self):
        uuid = self.full()
        element = next(p for p in collection_cache.get_campaign_proposals(uuid) if p["what"] == "element")
        self.post(f"{uuid}/proposals/{element['id']}/take")
        rows = {tr.td.get_text(strip=True): tr for tr in self.page(f"{uuid}/evidence").select(".cp-matrix tbody tr:not(.h)")}
        read, typed = rows["Storm-0940"], rows["<b>ARTEX</b>"]
        self.assertEqual([bool(td.select_one("span.ai")) for td in read.select("td.x")], [True, False])
        origin = " ".join(read.select("td.cp-note")[0].get_text(" ", strip=True).split())
        self.assertIn("Read by the AI in the text of source 1", origin)
        self.assertIn("“by Storm-0940”", origin)
        self.assertNotIn("AI", typed.select("td.cp-note")[0].get_text())

    def test_several_elements_are_added_at_once(self):
        uuid = self.full()
        self.post(f"{uuid}/context/add", {"kind": "malware", "value": ["Not in a galaxy", "<b>ARTEX</b>", " "]})
        self.assertEqual([e["value"] for e in campaigns.get_campaign(uuid).context], ["<b>ARTEX</b>", "Not in a galaxy"])
        self.post(f"{uuid}/context/add", {"kind": "malware", "value": ["not in a GALAXY"]})
        self.assertEqual(len(campaigns.get_campaign(uuid).context), 2)

    def test_an_empty_campaign_renders_too(self):
        uuid = campaigns.create("Empty").uuid
        for path in (uuid, f"{uuid}/sources", f"{uuid}/evidence", f"{uuid}/profile", f"{uuid}/links"):
            self.page(path)

    def test_what_is_no_campaign_is_not_found(self):
        other = self.misp.add_event(MISPEvent()).uuid
        for path in (other, f"{other}/evidence", f"{other}/pdf", f"{other}/indicators.csv", f"{other}/links"):
            self.assertEqual(self.client.get(f"/products/campaigns/{path}").status_code, 404, path)

    def test_selected_events_start_a_campaign_or_go_into_one(self):
        for uuid in (A, B):
            collection_cache.insert_event({"source_id": "news", "uuid": uuid, "event_id": "1", "info": "Story",
                                           "date": "2026-11-21", "tags": ["tlp:green"], "galaxy_names": []})
        made = self.post("add", json={"events": [{"uuid": A, "sourceId": "news"}], "title": "ARTEX"}).get_json()
        campaign = campaigns.list_campaigns()[0]
        self.assertEqual((made["ok"], made["url"]), (True, f"/products/campaigns/{campaign.uuid}"))
        self.assertEqual([c["title"] for c in self.client.get("/products/campaigns/open").get_json()["campaigns"]], ["ARTEX"])
        more = self.post("add", json={"events": [{"uuid": A, "sourceId": "news"}, {"uuid": B, "sourceId": "news"}],
                                      "campaign": campaign.uuid}).get_json()
        self.assertEqual((more["added"], more["message"]), (1, "1 event added to ARTEX. 1 already in it."))
        self.assertEqual(self.reading.call_args.args[1], {B})
        again = self.post("add", json={"events": [{"uuid": A, "sourceId": "news"}], "campaign": campaign.uuid}).get_json()
        self.assertEqual((again["added"], again["message"]), (0, "Already in ARTEX, nothing was added."))

    def test_data_collection_offers_both_and_marks_what_is_in_a_campaign(self):
        from webapp.routes import data_collection
        collection_cache.insert_event({"source_id": "news", "uuid": A, "event_id": "1", "info": "Story", "date": "2026-12-18",
                                       "tags": ["tlp:green"], "galaxy_names": []})
        uuid = self.campaign(source(A), title="<b>ARTEX</b>").uuid
        with mock.patch.object(data_collection, "_sources", return_value=[
                 {"id": "news", "kind": "scraper", "label": "Newsletter", "url": ""}]), \
             mock.patch.object(data_collection._matching, "get_requirements", return_value=([], [])), \
             mock.patch.object(collection_cache, "trigger_refresh", return_value=True):
            page = BeautifulSoup(self.client.get("/collection/").data, "html.parser")
            rows = BeautifulSoup(self.client.get("/collection/rows").data, "html.parser")
        self.assertEqual([i["data-campaign-mode"] for i in page.select(".campaign-item")], ["new", "existing"])
        badge = rows.select_one(".chip-campaign")
        self.assertEqual((badge["href"], badge.get_text(strip=True)), (f"/products/campaigns/{uuid}", "<b>ARTEX</b>"))

    def test_what_cannot_be_added_is_refused(self):
        uuid = self.campaign().uuid
        self.post(f"{uuid}/context/add", {"kind": "tlp", "value": "red"})
        self.assertEqual(campaigns.get_campaign(uuid).context, [])
        self.misp.events.clear()
        for body in ({}, {"events": "x"}, {"events": [{"uuid": C, "sourceId": "news"}], "title": "x"}, {"events": ["x"], "title": "x"}):
            self.assertEqual(self.post("add", json=body).status_code, 400, body)
        self.assertEqual(self.misp.events, {})

    def test_a_refusal_is_told_apart_from_a_failure_of_misp(self):
        """The log is for what went wrong, not for a rule that said no."""
        collection_cache.insert_event({"source_id": "news", "uuid": C, "event_id": "1", "info": "Story",
                                       "date": "2026-11-21", "tags": ["tlp:red"], "galaxy_names": []})
        uuid = self.campaign().uuid
        add = {"events": [{"uuid": C, "sourceId": "news"}, {"uuid": A, "sourceId": "other"}]}
        with self.assertNoLogs(routes.logger, "ERROR"):
            gone = self.post("add", json={**add, "campaign": B})
            nameless = self.post("add", json=add)
        self.assertEqual((gone.status_code, gone.get_json()["error"]), (400, "This campaign profile is no longer in MISP."))
        self.assertEqual((nameless.status_code, nameless.get_json()["error"]), (400, "A campaign needs a name."))
        with mock.patch.object(campaigns, "add_sources", side_effect=RuntimeError("down")), \
             self.assertLogs(routes.logger, "ERROR"):
            failed = self.post("add", json={**add, "campaign": uuid})
        self.assertEqual((failed.status_code, failed.get_json()["error"]), (502, "MISP did not take the change: down"))
        self.assertEqual(self.post("add", json={**add, "campaign": uuid}).get_json()["message"],
                         "1 event added to ARTEX. 1 not on Data collection. "
                         "The campaign is now TLP:RED, as its strictest source is.")

    def test_a_relevance_is_one_of_the_taxonomy(self):
        uuid = self.campaign().uuid
        self.assertEqual(self.post(f"{uuid}/sources/{C}/relevance", json={"relevance": "high"}).status_code, 400)
        self.assertTrue(self.post(f"{uuid}/sources/{A}/relevance", json={"relevance": "high"}).get_json()["ok"])
        self.assertEqual(self.post(f"{uuid}/sources/{A}/relevance", json={"relevance": "top"}).status_code, 400)
        self.assertEqual(campaigns.get_campaign(uuid).sources[0].relevance, "high")

    def test_the_ticked_sources_are_removed_together(self):
        uuid = self.campaign(source(A, read_at="now"), source(B, read_at="now"), source(C, read_at="now")).uuid
        for u in (A, B):
            collection_cache.set_campaign_indicators(uuid, u, [row("evil.example")])
        page = self.page(f"{uuid}/sources")
        ticks = page.select(".cp-source-cb")
        self.assertEqual([(i["value"], i["form"]) for i in ticks], [(u, "cp-remove-selected") for u in (A, B, C)])
        form = page.find(id="cp-remove-selected")
        self.post(form["action"].removeprefix("/zsazsa/products/campaigns/"), {"event_uuid": [A, C]})
        self.assertEqual([s.event_uuid for s in campaigns.get_campaign(uuid).sources], [B])
        self.assertEqual({r["event_uuid"] for r in collection_cache.get_campaign_indicators(uuid)}, {B})
        self.assertEqual(self.recorded.call_count, 1)
        for nothing in ({}, {"event_uuid": [A]}, {"event_uuid": ["x"]}):
            self.post(f"{uuid}/sources/remove", nothing)
        self.assertEqual(self.recorded.call_count, 1)
        row_form = self.page(f"{uuid}/sources").select_one("tbody form[action$='/sources/remove']")
        self.post(f"{uuid}/sources/remove", {"event_uuid": row_form.select_one("[name=event_uuid]")["value"]})
        self.assertEqual(campaigns.get_campaign(uuid).sources, [])

    def test_an_approved_campaign_offers_no_sources_to_tick(self):
        uuid = self.full()
        campaigns.approve(uuid)
        page = self.page(f"{uuid}/sources")
        self.assertEqual(page.select(".cp-source-cb, #cp-select-all, #cp-remove-selected"), [])
        self.post(f"{uuid}/sources/remove", {"event_uuid": [A]})
        self.assertEqual(len(campaigns.get_campaign(uuid).sources), 2)

    def test_the_analysis_is_that_of_the_event_in_misp(self):
        uuid = self.full()
        event = self.misp.events[uuid]
        self.assertEqual((event.analysis, campaigns.get_campaign(uuid).analysis), (0, "Initial"))
        form = {"title": "ARTEX", "status": "active", "tlp": "green", "analysis": "Ongoing"}
        self.post(f"{uuid}/profile", form)
        self.assertEqual((event.analysis, event.info), (1, "[zsazsa:campaign] ARTEX"))
        chosen = self.page(f"{uuid}/profile").select_one("#cp-analysis option[selected]")
        self.assertEqual(chosen["value"], "Ongoing")
        self.post(f"{uuid}/profile", {**form, "analysis": "Finished", "title": "Other"})
        self.assertEqual((event.analysis, event.info), (1, "[zsazsa:campaign] ARTEX"))
        campaigns.change(uuid, {"title": "Renamed"})
        self.assertEqual((event.analysis, event.info), (1, "[zsazsa:campaign] Renamed"))

    def test_the_publication_date_of_a_source_can_be_filled_in(self):
        uuid = self.campaign().uuid
        self.post(f"{uuid}/sources/{A}/published", {"published_date": "2026-11-10"})
        for day in ("2026-11", "2026-W45-1", "soon", (date.today() + timedelta(days=2)).isoformat()):
            self.post(f"{uuid}/sources/{A}/published", {"published_date": day})
        self.post(f"{uuid}/sources/{C}/published", {"published_date": "2026-11-10"})
        self.assertEqual([s.published_date for s in campaigns.get_campaign(uuid).sources], ["2026-11-10", ""])
        self.assertEqual(self.recorded.call_count, 1)

    def test_removing_a_moment_leaves_one_added_meanwhile(self):
        uuid = self.full()
        form = self.page(uuid).find("form", action=re.compile("/moments/remove$"))
        campaigns.add_moment(uuid, "2026-08", "", "Earlier use")
        self.post(f"{uuid}/moments/remove", {i["name"]: i["value"] for i in form.find_all("input")})
        self.assertEqual([m["text"] for m in campaigns.get_campaign(uuid).moments], ["Earlier use"])

    def test_a_proposal_that_is_gone_goes_back_to_where_it_was_taken(self):
        uuid = self.full()
        self.assertTrue(self.post(f"{uuid}/proposals/999/take", {"from": "overview"}).location.endswith(f"/{uuid}"))
        self.assertTrue(self.post(f"{uuid}/proposals/999/take").location.endswith("/evidence"))

    def test_a_campaign_is_deleted_unless_misp_refuses(self):
        uuid = self.full()
        self.misp.delete_event.side_effect = lambda ref, **_: {"errors": (403, {"message": "no"})}
        with self.assertLogs(routes.logger, "ERROR"):
            self.assertTrue(self.post(f"{uuid}/delete").location.endswith(uuid))
        self.assertTrue(collection_cache.get_campaign_indicators(uuid))
        self.recorded.assert_not_called()
        self.misp.delete_event.side_effect = lambda ref, **_: self.misp.events.pop(ref) and {}
        self.post(f"{uuid}/delete")
        self.assertEqual((self.misp.events, collection_cache.get_campaign_indicators(uuid)), ({}, []))

    def test_proposals_are_taken_or_dismissed_for_good(self):
        uuid = self.full()
        element, moment = collection_cache.get_campaign_proposals(uuid)
        self.post(f"{uuid}/proposals/{moment['id']}/take")
        self.post(f"{uuid}/proposals/{element['id']}/dismiss")
        campaign = campaigns.get_campaign(uuid)
        self.assertIn("First seen", [m["text"] for m in campaign.moments])
        self.assertIn(campaign_overview.element_key("actor", "Storm-0940"), campaign.left_out)
        self.assertEqual(collection_cache.get_campaign_proposals(uuid), [])

    def test_dismissing_what_a_source_has_by_now_leaves_it_in_the_campaign(self):
        uuid = self.full()
        tag = 'misp-galaxy:threat-actor="Storm-0940"'
        campaigns.add_sources(uuid, [source(C, context=[{"kind": "actor", "value": "Storm-0940", "tag": tag}])])
        element = collection_cache.get_campaign_proposals(uuid)[0]
        self.post(f"{uuid}/proposals/{element['id']}/dismiss")
        actors = campaign_overview.context(campaigns.get_campaign(uuid))["actor"]
        self.assertEqual([(e["name"], e["sources"]) for e in actors], [("Storm-0940", [3])])
        self.assertEqual([p["what"] for p in collection_cache.get_campaign_proposals(uuid)], ["moment"])

    def test_indicators_are_left_out_and_the_download_follows(self):
        uuid = self.full()
        self.post(f"{uuid}/indicators/leave_out", {"value": ["good.example"]})
        response = self.client.get(f"/products/campaigns/{uuid}/indicators.csv")
        self.assertIn("tlp-green", response.headers["Content-Disposition"])
        self.assertIn("evil.example", response.get_data(as_text=True))
        self.assertNotIn("good.example", response.get_data(as_text=True))
        self.assertEqual(json.loads(self.client.get(f"/products/campaigns/{uuid}/indicators.json").data)["feed"]["tlp"], "green")

    def test_the_indicators_of_a_source_that_is_off_are_not_shown(self):
        uuid = self.full()
        collection_cache.set_campaign_indicators(uuid, B, [row("good.example"), row("45.83.122.9", "ip-dst")])

        def listed(query):
            page = self.page(f"{uuid}/indicators?{query}")
            return ([tr.select_one(".cp-value").get_text() for tr in page.select("tr[data-sources]") if not tr.has_attr("hidden")],
                    [a.get_text() for a in page.select("[data-show]")][0],
                    [span.get_text() for span in page.select("#cp-ind-types .cp-bars > span")])

        self.assertEqual(listed("without=1"), (["good[.]example", "45[.]83[.]122[.]9"], "All 2", ["Domain", "IP address"]))
        self.assertEqual(listed("without=1&show=left_out")[0], [])
        self.assertEqual(listed("without=1,2"), ([], "All 0", []))
        with mock.patch.object(routes, "_SHOWN_INDICATORS", 1):
            page = self.page(f"{uuid}/indicators?without=2")
            self.assertEqual([tr["data-sources"] for tr in page.select("tr[data-sources]")], ["1 2"])
        page = self.page(f"{uuid}/evidence?without=2")
        self.assertEqual([i.has_attr("checked") for i in page.select(".cp-ind-source")], [True, False])
        response = self.post(f"{uuid}/indicators/leave_out?without=2", {"value": ["evil.example"]})
        self.assertTrue(response.location.endswith("evidence?without=2#indicators"), response.location)
        self.assertEqual(self.client.get("/products/campaigns/nothing/indicators").status_code, 404)

    def test_an_element_is_removed_without_loading_the_page_again(self):
        uuid = self.full()
        key = campaign_overview.element_key("technique", technique()["value"])

        def remove():
            return self.client.post(f"/products/campaigns/{uuid}/context/remove", data={"key": key},
                                    headers={"X-CSRF-Token": "test-token", "X-Requested-With": "XMLHttpRequest"})

        fresh = BeautifulSoup(remove().get_json()["html"], "html.parser")
        self.assertIn("Phishing", fresh.find(id="cp-left-out").get_text())
        self.assertNotIn("Phishing", fresh.find(id="cp-matrix").get_text())
        self.assertEqual(fresh.find(id="cp-kpi-elements").b.get_text(), "1")
        self.assertEqual(fresh.find(id="cp-evidence-count").get_text(), "3")
        self.post(f"{uuid}/context/add", {"kind": "malware", "value": ["Another"]})
        self.assertEqual(self.page(uuid).find(id="cp-evidence-count").get_text(), "4")
        self.assertEqual(json.loads(fresh.find(id="cp-has").string)["technique"], [])
        for path in (uuid, f"{uuid}/evidence"):
            ids = {tag["id"] for tag in self.page(path).select("[data-live]")}
            self.assertTrue({"cp-kpi-elements", "cp-has"} <= ids, path)
        campaigns.approve(uuid)
        self.assertEqual(remove().status_code, 400)

    def test_a_moment_is_changed_without_loading_the_page_again(self):
        uuid = self.full()

        def send(path, data=None):
            return self.client.post(f"/products/campaigns/{uuid}/{path}", data=data or {},
                                    headers={"X-CSRF-Token": "test-token", "X-Requested-With": "XMLHttpRequest"})

        def fresh(path, data=None):
            return BeautifulSoup(send(path, data).get_json()["html"], "html.parser")

        added = fresh("moments/add", {"start": "2025-01-15", "text": "Earliest use"})
        self.assertIn("Earliest use", added.find(id="cp-activity").get_text())
        self.assertIn("2025-01-15", added.find(id="cp-first-observed").get_text())
        self.assertIn("First seen", added.select_one(".cp-moments li.ai").get_text())
        item = next(li for li in added.select(".cp-moments li") if "Earliest use" in li.get_text())
        removed = fresh("moments/remove", {i["name"]: i["value"] for i in item.find_all("input")})
        self.assertNotIn("Earliest use", removed.find(id="cp-activity").get_text())
        self.assertNotIn("2025-01-15", removed.find(id="cp-first-observed").get_text())

        moment = next(p for p in collection_cache.get_campaign_proposals(uuid) if p["what"] == "moment")
        taken = fresh(f"proposals/{moment['id']}/take", {"from": "overview"})
        self.assertFalse(taken.select(".cp-moments li.ai"))
        self.assertIn("First seen", [m["text"] for m in campaigns.get_campaign(uuid).moments])
        self.assertEqual(self.recorded.call_count, 3)

        refused = send("moments/add", {"start": "soon", "text": "Later"})
        self.assertEqual((refused.status_code, refused.get_json()["ok"]), (400, False))
        self.assertEqual(send(f"proposals/{moment['id']}/take").status_code, 400)
        ids = {tag["id"] for tag in self.page(uuid).select("[data-live]")}
        self.assertTrue({"cp-activity", "cp-first-observed", "cp-latest-activity"} <= ids)
        campaigns.approve(uuid)
        self.assertEqual(send("moments/add", {"start": "2025-02", "text": "Late"}).status_code, 400)

    def test_the_profile_form_saves_and_says_what_is_wrong(self):
        uuid = self.full()
        form = {"title": "ARTEX 2", "status": "dormant", "analysis": "Ongoing", "tlp": "clear", "audience": ["SOC", "Other"], "current_status": "Quiet."}
        self.post(f"{uuid}/profile", form)
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.title, campaign.status, campaign.tlp, campaign.current_status),
                         ("ARTEX 2", "dormant", "green", "Quiet."))
        response = self.post(f"{uuid}/profile", {**form, "title": "", "current_status": "Still here"})
        self.assertIn("Still here", response.get_data(as_text=True))
        self.assertEqual(campaigns.get_campaign(uuid).title, "ARTEX 2")

    def test_the_profile_form_offers_only_what_is_kept(self):
        uuid = self.full()
        self.post(f"{uuid}/profile", {"title": "ARTEX", "status": "active", "analysis": "Initial", "tlp": "amber",
                                      "attribution": ["APT28", " Sand, Worm & Co ", "APT28", ""],
                                      "attribution_confidence": "low"})
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual(campaign.attribution, ["APT28", "Sand, Worm & Co"], "a name can have a comma")
        self.assertIn("**Attributed to:** APT28; Sand, Worm & Co (low confidence)",
                      campaign_overview.render_markdown(campaign, []))
        page = self.page(f"{uuid}/profile")
        self.assertEqual([i["value"] for i in page.select('.cp-pick input[type="hidden"]')], ["APT28", "Sand, Worm & Co"])
        self.assertIn("APT28; Sand, Worm & Co (low confidence)", page.select_one(".record-facts").get_text())
        levels = {i["value"]: (i.has_attr("disabled"), i.has_attr("checked")) for i in page.select('input[name="tlp"]')}
        self.assertEqual(levels, {"clear": (True, False), "green": (False, False), "amber": (False, True),
                                  "amber+strict": (False, False), "red": (False, False)})
        self.assertTrue(all(i.has_attr("checked") for i in page.select('input[name="source"]')))

    def test_the_recipients_follow_the_form_before_it_is_saved(self):
        uuid = self.full()
        self.page(f"{uuid}/recipients")
        saved = campaigns.get_campaign(uuid)
        misp_store.recipient_preview.assert_called_with("Campaign profile", saved.tlp, saved.audience)
        page = self.page(f"{uuid}/recipients?tlp=amber&audience=SOC&audience=Other")
        misp_store.recipient_preview.assert_called_with("Campaign profile", "amber", "SOC, Other")
        self.assertIn("not saved yet", page.get_text())
        self.page(f"{uuid}/recipients?tlp=green")
        misp_store.recipient_preview.assert_called_with("Campaign profile", "green", "")
        self.assertEqual(self.client.get(f"/products/campaigns/{uuid}/recipients?tlp=pink").status_code, 400)

    def test_build_with_ai_saves_the_form_and_uses_the_ticked_sources(self):
        uuid = self.full()
        form = {"title": "ARTEX", "status": "active", "analysis": "Initial", "tlp": "green", "current_status": "Quiet.", "build": "1"}
        with mock.patch.object(campaign_sources, "start") as start, \
                mock.patch.object(campaign_sources, "draft_parts") as draft:
            self.post(f"{uuid}/profile", {**form, "part": ["targeting"]})
            self.post(f"{uuid}/profile", {**form, "source": ["2"], "part": ["nonsense"]})
            start.assert_not_called()
            self.post(f"{uuid}/profile", {**form, "source": ["2"], "part": ["targeting", "current_status"]})
            start.assert_called_once()
            start.call_args.args[2]("log")
        draft.assert_called_once_with(uuid, {2}, {"targeting", "current_status"}, "log")
        self.assertEqual(campaigns.get_campaign(uuid).current_status, "Quiet.")

    def test_the_build_menu_ticks_the_empty_parts_and_the_ai_drafts(self):
        uuid = campaigns.change(self.full(), {"targeting": "Mine."}).uuid
        page = self.page(f"{uuid}/profile")
        ticked = {box["value"] for box in page.select('input[name="part"]') if box.has_attr("checked")}
        self.assertEqual(ticked, {f for f, _label in campaign_overview.PARTS} - {"targeting"})
        self.assertNotIn("Every part has text", page.get_text())

    def test_a_part_drafted_again_while_the_form_was_open_is_not_saved_over(self):
        uuid = campaigns.change(self.full(), {"targeting": "Old draft.",
                                              "ai_sections": ["executive_summary", "targeting"]}).uuid
        form = self.page(f"{uuid}/profile").find(id="cp-form")
        data = {"title": "ARTEX", "status": "active", "analysis": "Initial", "tlp": "green", "scope_scale": "Mine."}
        for hidden in form.select('input[type="hidden"]'):
            data.setdefault(hidden["name"], []).append(hidden["value"])
        data.update({t["name"]: t.get_text() for t in form.find_all("textarea") if t["name"] not in data})
        campaigns.change(uuid, {"targeting": "New draft."})
        self.post(f"{uuid}/profile", data)
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.targeting, campaign.scope_scale), ("New draft.", "Mine."))
        self.assertEqual((campaign.ai_sections, campaign.ai_edited), (["executive_summary", "targeting"], []))
        # What the analyst typed over it is theirs.
        self.post(f"{uuid}/profile", {**data, "targeting": "Analyst."})
        campaign = campaigns.get_campaign(uuid)
        self.assertEqual((campaign.targeting, campaign.ai_edited), ("Analyst.", ["targeting"]))

    def test_an_edited_ai_draft_says_so_beside_its_ai_draft_badge(self):
        uuid = campaigns.change(self.full(), {"targeting": "Mine.", "ai_edited": ["targeting"]}).uuid
        page = self.page(f"{uuid}/profile")

        def badges(field):
            return [(b.get_text(), b.has_attr("hidden")) for b in page.find(id=field).select("header .cp-ai")]

        self.assertEqual(badges("executive_summary"), [("AI draft", False), ("Edited", True)])
        self.assertEqual(badges("targeting"), [("AI draft", False), ("Edited", False)])
        self.assertEqual(badges("scope_scale"), [])
        box = page.find("input", attrs={"name": "part", "value": "targeting"})
        self.assertFalse(box.has_attr("checked"))
        self.assertIn("AI draft, edited", box.parent.get_text())
        overview = self.page(uuid)
        self.assertIn("2 parts drafted with AI", overview.get_text())
        targeting = next(d for d in overview.select("div.fw-semibold") if "Target information" in d.get_text())
        self.assertEqual([b.get_text() for b in targeting.select(".cp-ai")], ["AI draft", "Edited"])

    def test_approving_and_everything_that_sends_needs_publish_rights(self):
        uuid = self.full()
        self.can_publish.return_value = False
        self.post(f"{uuid}/approve")
        self.assertEqual(campaigns.get_campaign(uuid).review_state, "draft")
        self.can_publish.return_value = True
        answer = self.post(f"{uuid}/approve", {"return_to": "review"}, headers={"X-Requested-With": "XMLHttpRequest"}).get_json()
        self.assertEqual((answer["ok"], answer["state"]), (True, "approved"))
        self.deliver.assert_called_once()
        self.reviews.assert_called_once_with("publish", "campaign", uuid, "CP-00041")
        self.can_publish.return_value = False
        self.post(f"{uuid}/resend")
        self.post(f"{uuid}/reopen")
        self.deliver.assert_called_once()
        self.assertEqual(campaigns.get_campaign(uuid).review_state, "approved")

    def test_a_campaign_is_not_approved_while_a_job_works_on_it(self):
        uuid = self.full()
        with mock.patch.object(campaign_sources, "running_job", return_value={"id": "j"}):
            self.post(f"{uuid}/approve")
        self.assertEqual(campaigns.get_campaign(uuid).review_state, "draft")

    def test_a_slow_ai_job_is_checked_against_the_settings_of_its_own_feature(self):
        for action, feature in ((campaign_sources.DRAFT_ACTION, "draft_campaign"),
                                (campaign_sources.PROPOSE_ACTION, "propose_campaign_context")):
            self.assertIn(feature, ai_config.FEATURES)
            with mock.patch.object(job_store, "get_job", return_value={"action": action, "status": "running"}), \
                 mock.patch.object(job_store, "worker_alive", return_value=True), \
                 mock.patch("analyser.llm.service_status", return_value={"reachable": True}) as asked:
                answer = self.client.get("/pipeline/jobs/j/probe").get_json()
            asked.assert_called_once_with(feature)
            self.assertEqual(answer["ai"], {"reachable": True})

    def test_a_rejection_has_its_reason(self):
        uuid = self.full()
        self.post(f"{uuid}/reject", {"reason": "Two campaigns in one"})
        self.assertIn("Two campaigns in one", self.page(uuid).get_text())
        self.reviews.assert_called_once_with("reject", "campaign", uuid, "CP-00041")

    def test_a_product_that_is_no_alert_or_advisory_is_not_linked(self):
        uuid = self.full()
        self.post(f"{uuid}/links/add", {"product": B})
        self.assertEqual(campaigns.get_campaign(uuid).linked_products, [])
        with mock.patch.object(misp_store, "get_fia", return_value=SimpleNamespace()):
            self.post(f"{uuid}/links/add", {"product": B})
        self.assertEqual(campaigns.get_campaign(uuid).linked_products, [B])

    def test_a_product_starts_with_the_sources_of_the_campaign(self):
        uuid = self.full()
        where = self.client.get(f"/products/campaigns/{uuid}/make/alert").headers["Location"]
        self.assertIn(A, where)
        self.assertIn(B, where)
        where = self.client.get(f"/products/campaigns/{uuid}/make/advisory?cve=CVE-2026-1234").headers["Location"]
        self.assertIn(A, where)
        self.assertNotIn(B, where)

    def test_the_pdf_has_the_tlp_and_not_the_notes(self):
        uuid = self.full()
        campaigns.change(uuid, {"notes": "for us only"})
        with mock.patch("webapp.branding.render_pdf", return_value=b"%PDF") as render:
            self.assertEqual(self.client.get(f"/products/campaigns/{uuid}/pdf").status_code, 200)
        html = render.call_args.args[0]
        self.assertIn("TLP:GREEN", html)
        self.assertIn("evil[.]example", html)
        self.assertNotIn("for us only", html)
        self.assertNotIn("<script>", html)


class TheDelivery(CampaignCase):
    def deliver(self, uuid, stakeholders=("someone",)):
        sent = {}

        def send(campaign, markdown, recipients):
            sent.update(tlp=campaign.tlp, markdown=markdown, recipients=recipients)
            return {}

        with mock.patch.object(misp_store, "eligible_recipients", return_value=list(stakeholders)) as eligible, \
             mock.patch("notifier.dispatcher.send_campaign_profile", side_effect=send), \
             mock.patch("notifier.dispatcher.delivery_outcome", return_value=(True, "sent")):
            answer = routes._deliver(uuid, "https://zsazsa.example/c", "publish")(lambda message: None)
        return answer, eligible, sent

    def test_only_those_cleared_for_its_tlp_and_audience_get_it(self):
        uuid = self.ready().uuid
        answer, eligible, sent = self.deliver(uuid)
        self.assertEqual(answer, (True, "sent"))
        eligible.assert_called_once_with("Campaign profile", "green", "SOC")
        self.assertEqual((sent["tlp"], sent["recipients"]), ("green", ["someone"]))
        self.assertIn("TLP:GREEN", sent["markdown"])
        self.assertIn("https://zsazsa.example/c", sent["markdown"])

    def test_a_delivery_that_breaks_off_is_left_to_the_job_to_report(self):
        uuid = self.ready().uuid
        with mock.patch.object(misp_store, "eligible_recipients", return_value=[]), \
             mock.patch("notifier.dispatcher.send_campaign_profile", side_effect=RuntimeError("SMTP down")), \
             self.assertRaisesRegex(RuntimeError, "SMTP down"):
            routes._deliver(uuid, "https://zsazsa.example/c", "publish")(lambda message: None)

    def test_a_campaign_that_is_gone_is_not_sent(self):
        (ok, _why), eligible, _sent = self.deliver(B)
        self.assertFalse(ok)
        eligible.assert_not_called()

    def test_every_channel_names_the_tlp_and_the_update(self):
        from notifier import email, mattermost, teams

        uuid = self.ready().uuid
        campaigns.approve(uuid)
        campaigns.reopen(uuid)
        campaign, _, _ = campaigns.approve(uuid)
        with mock.patch.object(email, "send_email", return_value=True) as mail, \
             mock.patch.object(mattermost, "_chunk_and_send", return_value=True) as chat, \
             mock.patch.object(mattermost, "_active_webhooks", return_value=["x"]), \
             mock.patch.object(teams, "send_card", return_value=True) as card:
            for channel in (email, mattermost, teams):
                self.assertTrue(channel.send_campaign_profile_notification(campaign, "text", channel_ids=["one"]))
        self.assertEqual(mail.call_args.args[1], f"[CTI] TLP:GREEN - {campaign.cp_id}: ARTEX (update 1)")
        self.assertIn("Campaign profile (update 1)", chat.call_args.args[1])
        self.assertEqual(chat.call_args.args[3], "green")
        self.assertEqual((card.call_args.kwargs["tlp"], card.call_args.kwargs["subtitle"]), ("green", "ARTEX"))


class WhereItIsUsed(CampaignCase):
    def test_an_event_says_which_campaigns_it_is_in(self):
        uuid = self.campaign().uuid
        for name in ("list_briefings", "list_fias", "list_veas", "list_tlrs"):
            self.enterContext(mock.patch.object(misp_store, name, return_value=[]))
        self.assertEqual([(p["type"], p["uuid"]) for p in misp_store.find_products_using_source(A)], [("campaign", uuid)])
        self.assertEqual(misp_store.find_products_using_source(C), [])

    def test_the_mcp_server_tells_its_sources_from_what_it_only_mentions(self):
        uuid = campaigns.change(self.campaign().uuid, {"dismissed_events": [C]}).uuid
        event = self.misp.events[uuid]
        self.assertEqual(search._referenced_uuids(event), {A: "source", B: "source"})
        # A source read before the profile's own object is not taken for it.
        event.objects.reverse()
        self.assertEqual(search._product_fields(event)["title"], "ARTEX")

    def test_the_sweep_reads_the_index_again_and_keeps_it_when_misp_fails(self):
        uuid = self.campaign().uuid
        collection_cache.set_campaign_events(uuid, "Old name", [C])
        campaigns.sync_index()
        self.assertEqual(collection_cache.get_campaigns_by_event(), {u: [{"uuid": uuid, "title": "ARTEX"}] for u in (A, B)})
        with mock.patch.object(misp_store, "_tagged_events", side_effect=RuntimeError("down")), \
             self.assertLogs(campaigns.logger, "WARNING"):
            campaigns.sync_index()
        self.assertEqual(set(collection_cache.get_campaigns_by_event()), {A, B})


if __name__ == "__main__":
    unittest.main()
