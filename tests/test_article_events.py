"""The draft MISP event of an extracted article, its review, its editor and
its push (webapp.article_events).

Pins that only an extraction draft is ever loaded from an id, that what is
pushed leaves zsazsa's own tags, its record and its state behind and keeps
local tags local, that the event's own TLP decides where it may go and how
far it is shared, whatever TLP the push names, that publishing needs MISP's
publish permission and the push goes on without it, that ticking and to_ids
write to the draft with to_ids as the analyst set it, and that extracting again
leaves what the analyst changed without adding a second copy of an object or a
reference beside it. A galaxy cluster the analyst tags the draft with in the
editor fills its vertex of the Diamond Model. An indicator on a warninglist is
left out with its relationships. The editor refuses a change that names nothing and saves a field
moved to another relation, and the draft's record names the prompt the AI
settings gave the model.

MISP is an autospec of PyMISP; nothing is written anywhere.

    python -m unittest tests.test_article_events
"""

import hashlib
import unittest
from unittest import mock

import requests
from pymisp import MISPAttribute, MISPEvent, MISPTag, MISPTaxonomy, PyMISP, PyMISPError

import config
from webapp import article_events as ae
from webapp import misp_store

SOURCE = "e0ab0ec6-75e2-4cbf-985d-d93f59fcd974"
DRAFT = "5b7c2f0e-9a41-4d3b-8e6f-1c2d3e4f5a6b"
A1, A2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
CLIENT = ae._client  # Push stands in for it; the test of an unreachable server needs it back.


def draft(tags=(("tlp:clear", False), ("admiralty-scale:source-reliability=\"b\"", False),
                ('misp-galaxy:malpedia="Satacom"', False), ('workflow:state="complete"', True),
                (ae.TAG_RECORD, True), (ae.TAG_REVIEW, True))):
    e = MISPEvent()
    e.from_dict(uuid=DRAFT, id="7", info="ROMULUS delivers CNCMachineRMS", date="2026-11-20", threat_level_id=4,
                analysis=0, distribution=0, extends_uuid=SOURCE)
    for name, local in tags:
        e.add_tag(name).local = local
    e.add_attribute("domain", "veriffication-redirect.com", uuid=A1, to_ids=True, timestamp=100,
                    category="Network activity")
    e.add_attribute("link", "https://thehackernews.com/a.html", uuid=A2, to_ids=False, timestamp=100,
                    category="External analysis")
    state = e.add_attribute("attachment", "extraction-1.json", comment=ae.STATE_COMMENT, category="Internal reference")
    state.data = b"{}"
    f = e.add_object(name="file", standalone=False)
    f.add_attribute("filename", value="IconEdit2Turb.msi")
    record = misp_store._build_obj(ae.OBJECT)
    record.add_attribute("source-uuid", value=SOURCE, type="text")
    e.add_object(record)
    return e


def state(**extra):
    item = {"id": "i1", "vertex": "infrastructure", "kind": "domain", "value": "veriffication-redirect.com",
            "candidate": 1, "role": "lure", "assertion": "observed", "activity": "a1", "block": 23, "aliases": [],
            "map": {"as": "attribute", "type": "domain", "category": "Network activity", "label": "domain attribute"},
            "ticked": True, "to_ids": False}
    base = {"extraction": {"title": "ROMULUS", "summary": "", "activities": [{"id": "a1", "name": "Lure", "main": True}],
                           "items": [item], "relationships": [], "left_out": [], "meta": {}},
            "blocks": [], "candidates": [], "made": {}, "references": {}, "diamond": {}, "hand_tags": [],
            "pushes": [], "meta": {"model": "m", "prompt": "p", "at": "now", "by": "a@b"},
            "source": {"uuid": SOURCE, "server": "scraper", "label": "MISP scraper", "title": "t", "date": "2026-11-20",
                       "url": "", "tlp": "clear", "sha256": "x"}}
    base.update(extra)
    return base


class Guard(unittest.TestCase):
    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.enterContext(mock.patch.object(misp_store, "_misp", return_value=self.misp))

    def test_an_id_that_names_another_event_is_no_draft(self):
        other = MISPEvent()
        other.from_dict(uuid=A1, id="3", info="A PIR")
        self.misp.get_event.return_value = other
        self.assertIsNone(ae.get_draft(A1))
        self.assertIsNone(ae.get_draft("../events/delete/3"))
        self.misp.get_event.return_value = draft()
        self.assertEqual(ae.get_draft(DRAFT).uuid, DRAFT)

    def test_the_draft_of_an_article_is_the_extraction_whose_record_names_it(self):
        """Not a UUID that follows from the article's: MISP blocks the UUID of
        a deleted event, which would keep the article from being extracted again."""
        other = draft()
        other.id = "9"
        misp_store._get_obj(other, ae.OBJECT).attributes[0].value = A1
        self.misp.search.return_value = [other, draft()]
        self.assertEqual(int(ae.find_draft(SOURCE).id), 7)
        self.assertEqual(self.misp.search.call_args.kwargs["tags"], [ae.TAG_RECORD, ae.TAG_PUSHED])
        self.misp.search.return_value = [other]
        self.assertIsNone(ae.find_draft(SOURCE))

    def test_misp_not_answering_is_not_taken_for_no_draft(self):
        """A search that timed out read as no draft yet, so Extract again made
        a second draft and left the reviewed one behind."""
        self.misp.search.return_value = {"errors": (500, "down")}
        with self.assertRaises(ae.ExtractionError):
            ae.find_draft(SOURCE)
        self.misp.search.side_effect = TimeoutError("read timed out")
        with self.assertLogs(ae.logger, "WARNING"), self.assertRaises(ae.ExtractionError):
            ae.find_draft(SOURCE)

    def test_a_pushed_draft_reads_as_pushed_for_a_key_with_sync_permission(self):
        """MISP leaves local tags out of what it finds for a key with sync
        permission unless asked, and the state of a draft is a local tag, so
        the article's page called a pushed draft one in review."""
        def search(**filters):
            found = draft(tags=(("tlp:clear", False), (ae.TAG_RECORD, True), (ae.TAG_PUSHED, True)))
            if filters.get("excludeLocalTags") is not False:
                found.tags = [t for t in found.tags if not t.local]
            return [found]
        self.misp.search.side_effect = search
        self.assertEqual(ae.state_tag(ae.find_draft(SOURCE)), "pushed")
        with mock.patch.object(ae.collection_cache, "get_extractions", return_value={}), \
             mock.patch.object(ae.collection_cache, "replace_extractions") as listed, \
             mock.patch.object(ae, "load_state", return_value=state()), \
             mock.patch.object(ae, "push_targets", return_value=[]):
            ae.sync_extraction_index()
        self.assertEqual(self.misp.search.call_args.kwargs["excludeLocalTags"], False)
        self.assertEqual([r["draft_uuid"] for r in listed.call_args.args[0]], [DRAFT])

    def test_a_new_draft_has_a_uuid_of_its_own(self):
        source = MISPEvent()
        source.from_dict(uuid=SOURCE, id="10562", info="ROMULUS")
        self.misp.add_event.side_effect = RuntimeError("stop")
        with mock.patch.object(ae, "find_draft", return_value=None), self.assertRaises(RuntimeError):
            ae._write_draft(self.misp, source, None, [], [], state()["source"], state()["extraction"], {}, {})
        made = self.misp.add_event.call_args.args[0]
        self.assertNotIn(made.uuid, (SOURCE, DRAFT))
        self.assertEqual(made.extends_uuid, SOURCE)

    def test_a_new_draft_has_the_articles_tlp_global_and_its_admiralty_scale_local(self):
        """The scraper's admiralty-scale:source-reliability="b" became a global
        tag of the draft, to be shared on by every server it was pushed to."""
        source = MISPEvent()
        source.from_dict(uuid=SOURCE, id="10562", info="ROMULUS")
        for name in ("tlp:green", 'admiralty-scale:source-reliability="b"', 'workflow:state="incomplete"',
                     'misp-galaxy:country="china"', 'misp-galaxy:sector="Energy"'):
            source.add_tag(name)
        with mock.patch.object(ae, "find_draft", return_value=None), \
             mock.patch.object(misp_store, "_add_event", side_effect=RuntimeError("stop")) as add, \
             self.assertRaises(RuntimeError):
            ae._write_draft(self.misp, source, None, [], [], state()["source"], state()["extraction"], {}, {})
        self.assertEqual([t.name for t in add.call_args.args[1].tags],
                         ["tlp:green", 'misp-galaxy:country="china"', 'misp-galaxy:sector="Energy"'],
                         "the context the analysts gave the article on Data collection comes along")
        self.assertEqual(add.call_args.kwargs["local_tags"],
                         [ae.TAG_RECORD, ae.TAG_REVIEW, 'admiralty-scale:source-reliability="b"'])


class Portable(unittest.TestCase):
    def test_what_is_pushed_leaves_zsazsa_behind_and_keeps_local_tags_apart(self):
        payload, local = ae.portable(draft(), 2, "green")
        ev = payload["Event"]
        self.assertEqual([t["name"] for t in ev["Tag"]],
                         ['admiralty-scale:source-reliability="b"', 'misp-galaxy:malpedia="Satacom"', "tlp:green"])
        self.assertEqual(local, ['workflow:state="complete"'])
        self.assertEqual([a["value"] for a in ev["Attribute"]],
                         ["veriffication-redirect.com", "https://thehackernews.com/a.html"])
        self.assertEqual([o["name"] for o in ev["Object"]], ["file"])
        self.assertEqual((ev["distribution"], ev["published"], ev["uuid"], ev["extends_uuid"]), (2, False, DRAFT, SOURCE))
        self.assertTrue(ev["Attribute"][0]["to_ids"])

    def test_without_a_new_distribution_or_tlp_the_events_own_are_kept(self):
        ev = ae.portable(draft(), None, None)[0]["Event"]
        self.assertEqual(ev["distribution"], 0)
        self.assertIn("tlp:clear", [t["name"] for t in ev["Tag"]])

    def test_an_object_for_the_organisation_only_is_not_shared_wider(self):
        """An object's distribution 0 read as unset, so it went out as the
        event's, wider than "Your organisation only"."""
        event = draft()
        for o in event.objects:
            o.distribution = 0
        stored = mock.Mock()
        stored.data.getvalue.return_value = b"{}"
        with mock.patch.object(misp_store, "fetch_attachment", return_value=stored):
            objects = ae.portable(event, 2, None, record=True)[0]["Event"]["Object"]
        self.assertEqual({o["name"]: o["distribution"] for o in objects}, {"file": 0, ae.OBJECT: 5},
                         "zsazsa's record goes as the event does, when it is asked for")


class Push(unittest.TestCase):
    TARGETS = [{"id": "zsazsa-store", "label": "MISP webapp store", "url": "https://own", "api_key": "k",
                "verify_tls": True, "own": True, "here": True, "credit": False},
               {"id": "community-misp", "label": "Community MISP", "url": "https://community.example", "api_key": "k",
                "verify_tls": True, "own": False, "here": False, "credit": False}]

    def setUp(self):
        self.own = mock.create_autospec(PyMISP, instance=True)
        self.there = mock.create_autospec(PyMISP, instance=True)
        self.own.get_event.return_value = draft()
        self.there.event_exists.return_value = False
        added = MISPEvent()
        added.from_dict(uuid=DRAFT, id="901", info="x")
        self.there.add_event.return_value = added
        self.there.get_event.return_value = added
        self.there.values_in_warninglist.return_value = {}
        self.there.add_event_report.return_value = MISPEvent()
        for patch in (mock.patch.object(misp_store, "_misp", return_value=self.own),
                      mock.patch.object(ae, "get_draft", side_effect=lambda uuid: draft()),
                      mock.patch.object(ae, "load_state", return_value=state()),
                      mock.patch.object(ae, "save_state"),
                      mock.patch.object(misp_store, "_sync_object_attributes"),
                      mock.patch.object(ae, "push_targets", return_value=self.TARGETS),
                      mock.patch.object(ae.collection_cache, "set_extraction"),
                      mock.patch.object(ae, "_client", side_effect=lambda t: self.own if t["here"] else self.there),
                      mock.patch.object(ae.audit, "record")):
            self.enterContext(patch)

    def push(self, may_publish=True, **data):
        return ae.push(DRAFT, {"target": "community-misp", "distribution": 1, **data}, "a@b", may_publish)

    def test_tlp_red_goes_only_to_zsazsas_own_misp(self):
        with mock.patch.object(ae, "event_tlp", return_value="red"), \
             self.assertRaisesRegex(ae.ExtractionError, "only to zsazsa's own MISP"):
            self.push(distribution=0)
        self.there.add_event.assert_not_called()

    def test_the_tlp_limits_the_distribution(self):
        with mock.patch.object(ae, "event_tlp", return_value="amber"), \
             self.assertRaisesRegex(ae.ExtractionError, "allows at most"):
            self.push(distribution=3)

    def test_the_event_goes_out_under_its_own_tlp_whatever_the_push_says(self):
        """The dialog offered a TLP of its own, read when the page loaded, so an
        event set to TLP:RED in the editor afterwards could be pushed as GREEN."""
        red = draft(tags=(("tlp:red", False), (ae.TAG_RECORD, True), (ae.TAG_REVIEW, True)))
        with mock.patch.object(ae, "get_draft", return_value=red), \
             self.assertRaisesRegex(ae.ExtractionError, "TLP:RED"):
            self.push(tlp="green", distribution=0)
        self.there.add_event.assert_not_called()
        amber = draft(tags=(("tlp:amber", False), (ae.TAG_RECORD, True), (ae.TAG_REVIEW, True)))
        with mock.patch.object(ae, "get_draft", return_value=amber):
            self.push(tlp="clear")
        tags = [t["name"] for t in self.there.add_event.call_args.args[0]["Event"]["Tag"]]
        self.assertIn("tlp:amber", tags)
        self.assertNotIn("tlp:clear", tags)

    def test_a_server_that_does_not_allow_pushing_is_refused(self):
        with self.assertRaisesRegex(ae.ExtractionError, "may not push"):
            self.push(target="elsewhere")

    def test_a_server_that_does_not_answer_is_said_so_and_nothing_is_recorded(self):
        """PyMISP raises its own error, or that of requests, for a server it
        cannot reach, and the push and its check answered with a server error page."""
        with mock.patch.object(ae, "_client", CLIENT), \
             mock.patch.object(ae.pymisp, "PyMISP", side_effect=PyMISPError("Unable to connect to MISP")), \
             self.assertLogs(ae.logger, "WARNING"):
            with self.assertRaisesRegex(ae.ExtractionError, "Community MISP did not answer"):
                self.push()
            with self.assertRaisesRegex(ae.ExtractionError, "Community MISP did not answer"):
                ae.push_check(DRAFT, "community-misp")
        self.there.event_exists.side_effect = requests.ConnectionError("reset")
        with self.assertRaisesRegex(ae.ExtractionError, "stopped answering"), self.assertLogs(ae.logger, "WARNING"):
            self.push()
        ae.save_state.assert_not_called()
        ae.collection_cache.set_extraction.assert_not_called()

    def test_pushed_elsewhere_with_local_tags_local_and_unpublished_without_the_permission(self):
        answer = self.push(may_publish=False, publish=True)
        payload = self.there.add_event.call_args.args[0]
        self.assertEqual(payload["Event"]["distribution"], 1)
        self.there.tag.assert_any_call(DRAFT, 'workflow:state="complete"', local=True)
        self.there.publish.assert_not_called()
        self.assertFalse(answer["published"])
        self.assertIn("publish permission", " ".join(answer["notes"]))
        self.assertEqual(self.there.add_event_report.call_count, 0, "the draft has no report")
        self.own.tag.assert_any_call(DRAFT, ae.TAG_PUSHED, local=True)
        pushes = ae.save_state.call_args.args[2]["pushes"]
        self.assertEqual((pushes[-1]["target"], pushes[-1]["published"]), ("community-misp", False))

    def test_zsazsas_record_goes_along_only_when_asked(self):
        """For ordinary sharing the extraction object and the two JSON files stay behind."""
        self.push()
        sent = self.there.add_event.call_args.args[0]["Event"]
        self.assertNotIn(ae.OBJECT, [o["name"] for o in sent["Object"]])
        self.assertNotIn("attachment", [a["type"] for a in sent["Attribute"]])
        self.there.add_event.reset_mock()
        stored = mock.Mock()
        stored.data.getvalue.return_value = b'{"made": {}}'
        with mock.patch.object(misp_store, "fetch_attachment", return_value=stored):
            self.push(record=True)
        sent = self.there.add_event.call_args.args[0]["Event"]
        self.assertIn(ae.OBJECT, [o["name"] for o in sent["Object"]])
        files = [a for a in sent["Attribute"] if a["type"] == "attachment"]
        self.assertEqual([(a["comment"], a["distribution"], a["data"]) for a in files],
                         [(ae.STATE_COMMENT, 5, "eyJtYWRlIjoge319")])
        self.assertTrue(ae.save_state.call_args.args[2]["pushes"][-1]["record"])

    def test_the_push_keeps_where_the_event_is_and_data_collection_links_it(self):
        answer = self.push()
        self.assertEqual(answer["url"], "https://community.example/events/view/" + DRAFT)
        self.assertEqual(ae.save_state.call_args.args[2]["pushes"][-1]["url"], answer["url"])
        ae.collection_cache.set_extraction.assert_called_once_with(SOURCE, DRAFT, "Community MISP", answer["url"])

    def test_published_there_with_the_permission(self):
        self.there.publish.return_value = {"message": "ok"}
        self.assertTrue(self.push(publish=True)["published"])
        self.there.publish.assert_called_once()

    def credited(self, credit=True):
        """A push to Community MISP of a draft with the article, its Diamond
        Model and a note, with "Include zsazsa header and source" as given."""
        e = draft()
        for name in (ae.ORIGINAL_REPORT, ae.DIAMOND_REPORT, "Analyst notes"):
            e.add_event_report(name, f"{name} text")
        targets = [self.TARGETS[0], {**self.TARGETS[1], "credit": credit}]
        with mock.patch.object(ae, "get_draft", return_value=e), \
             mock.patch.object(ae, "push_targets", return_value=targets):
            self.push()
        tags = [t["name"] for t in self.there.add_event.call_args.args[0]["Event"]["Tag"]]
        reports = {c.args[1].name: c.args[1].content for c in self.there.add_event_report.call_args_list}
        return tags, reports

    def test_a_server_that_asks_for_it_gets_zsazsas_header_and_source_tag(self):
        tags, reports = self.credited()
        self.assertIn('curation:source="zsazsa"', tags)
        header = ("*Extracted with zsazsa, a CTI program management and production platform built around MISP - "
                  "<https://zsazsa-project.org/>*\n\n")
        self.assertEqual(reports, {ae.ORIGINAL_REPORT: header + "Original article text",
                                   ae.DIAMOND_REPORT: header + "Diamond Model text",
                                   "Analyst notes": "Analyst notes text"})
        self.own.update_event_report.assert_not_called()

    def test_other_servers_get_neither(self):
        tags, reports = self.credited(credit=False)
        self.assertNotIn('curation:source="zsazsa"', tags)
        self.assertEqual(reports[ae.ORIGINAL_REPORT], "Original article text")

    def test_pushed_again_the_header_is_not_added_twice(self):
        e = draft()
        article = e.add_event_report(ae.ORIGINAL_REPORT, "The article")
        there = MISPEvent()
        there.from_dict(uuid=DRAFT, id="901", info="x")
        there.add_event_report(ae.ORIGINAL_REPORT, f"{ae.CREDIT_HEADER}\n\nThe article", uuid=article.uuid)
        self.there.event_exists.return_value = True
        self.there.get_event.return_value = there
        with mock.patch.object(ae, "get_draft", return_value=e), \
             mock.patch.object(ae, "push_targets", return_value=[{**self.TARGETS[1], "credit": True}]):
            self.push()
        self.there.update_event_report.assert_not_called()
        self.there.add_event_report.assert_not_called()

    def pushed_again(self, earlier: dict):
        """A second push to Community MISP of the draft, raised from TLP:CLEAR
        to TLP:AMBER and without its Satacom cluster since the push before."""
        e = draft(tags=(("tlp:amber", False), ('admiralty-scale:source-reliability="b"', False),
                        (ae.TAG_RECORD, True), (ae.TAG_REVIEW, True)))
        there = MISPEvent()
        there.from_dict(uuid=DRAFT, id="901", info="x")
        for name, local in (("tlp:clear", False), ('misp-galaxy:malpedia="Satacom"', False),
                            ('admiralty-scale:source-reliability="b"', False), ("their:own", False),
                            ('workflow:state="complete"', True)):
            there.add_tag(name).local = local
        self.there.event_exists.return_value = True
        self.there.get_event.return_value = there
        pushes = [{"target": "community-misp", "label": "Community MISP", "at": "then", "by": "a@b",
                   "uuids": [], **earlier}]
        with mock.patch.object(ae, "get_draft", return_value=e), \
             mock.patch.object(ae, "load_state", return_value=state(pushes=pushes)):
            self.push()
        return {c.args[1] for c in self.there.untag.call_args_list}

    def test_pushed_again_what_the_push_before_sent_and_this_one_does_not_comes_off(self):
        """MISP only adds the tags an edit sends, so the event there stayed
        TLP:CLEAR beside TLP:AMBER, with the cluster the analyst removed."""
        gone = self.pushed_again({"tlp": "clear", "tags": ["tlp:clear", 'misp-galaxy:malpedia="Satacom"',
                                                          'admiralty-scale:source-reliability="b"']})
        self.assertEqual(gone, {"tlp:clear", 'misp-galaxy:malpedia="Satacom"'})
        sent = ae.save_state.call_args.args[2]["pushes"][-1]["tags"]
        self.assertEqual(sent, ['admiralty-scale:source-reliability="b"', "tlp:amber"])

    def test_pushed_again_after_a_push_that_kept_no_tags_its_tlp_comes_off(self):
        self.assertEqual(self.pushed_again({"tlp": "clear"}), {"tlp:clear"})

    def test_the_push_dialog_names_the_source_tag(self):
        self.there.search_tags.return_value = []
        with mock.patch.object(ae, "push_targets", return_value=[{**self.TARGETS[1], "credit": True}]):
            check = ae.push_check(DRAFT, "community-misp")
        self.assertIn('curation:source="zsazsa"', check["global_tags"])
        self.assertIn('curation:source="zsazsa"', check["unknown_tags"])

    def test_pushed_here_the_draft_becomes_the_event(self):
        self.push(target="zsazsa-store", distribution=2)
        sent = self.own.update_event.call_args.args[0]
        self.assertEqual(sent.distribution, 2)
        self.own.untag.assert_any_call(DRAFT, ae.TAG_RECORD)
        self.there.add_event.assert_not_called()


class PromptVersion(unittest.TestCase):
    def test_it_is_the_version_of_the_prompt_the_ai_settings_pick(self):
        """The record named the default prompt's version also when the AI tab gave the feature another."""
        with mock.patch("core.ai_config.get_feature", return_value={"prompt": "custom.md"}), \
             mock.patch("analyser.llm.read_prompt", return_value="Custom prompt") as read:
            version = ae._prompt_version()
        read.assert_called_once_with("custom.md")
        self.assertEqual(version, hashlib.sha256(b"Custom prompt").hexdigest()[:12])


class Comment(unittest.TestCase):
    def test_an_item_without_a_block_names_none_in_misp(self):
        extraction = state()["extraction"]
        item = {**extraction["items"][0], "block": None}
        self.assertEqual(ae._comment(extraction, item), "lure: Lure")
        self.assertEqual(ae._comment(extraction, extraction["items"][0]), "lure: Lure (block 23)")


class Extract(unittest.TestCase):
    def test_an_extraction_writes_the_draft_and_data_collection_learns_of_it(self):
        """A name in extract() shadowed the galaxies it checks against, so every
        extraction stopped before the model's answer was checked."""
        from analyser import llm

        source = MISPEvent()
        source.from_dict(uuid=SOURCE, id="10562", info="ROMULUS", date="2026-11-20")
        from core import article_extract
        blocks = article_extract.cut("ROMULUS delivers CNCMachineRMS.")
        article = mock.Mock(content="ROMULUS delivers CNCMachineRMS.")
        misp = mock.create_autospec(PyMISP, instance=True)
        with mock.patch.object(ae, "read_article", return_value=(source, article, blocks)), \
             mock.patch.object(ae, "known", return_value={}) as galaxies, \
             mock.patch.object(llm, "extract_article_event", return_value={"title": "T"}), \
             mock.patch.object(llm, "feature_model", return_value="m"), \
             mock.patch.object(misp_store, "_misp", return_value=misp), \
             mock.patch.object(ae, "_leave_out_warninglisted"), \
             mock.patch.object(ae, "_write_draft", return_value=DRAFT), \
             mock.patch.object(ae.collection_cache, "get_extractions", return_value={}), \
             mock.patch.object(ae.collection_cache, "set_extraction") as listed:
            self.assertEqual(ae.extract({"id": "scraper", "label": "MISP scraper"}, SOURCE, "a@b"), DRAFT)
        galaxies.assert_called_once_with()
        listed.assert_called_once_with(SOURCE, DRAFT)


class Index(unittest.TestCase):
    """The list of extracted articles Data collection reads from its cache."""

    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.enterContext(mock.patch.object(misp_store, "_misp", return_value=self.misp))
        self.enterContext(mock.patch.object(ae.collection_cache, "replace_extractions"))
        self.enterContext(mock.patch.object(ae, "push_targets", return_value=Push.TARGETS))

    def test_the_drafts_on_zsazsas_misp_make_the_list(self):
        self.misp.search.return_value = [draft()]
        pushed = state(pushes=[{"target": "community-misp", "label": "Community MISP", "at": "now", "by": "a@b",
                                "published": False, "distribution": 1, "tlp": "clear", "uuids": []}])
        with mock.patch.object(ae.collection_cache, "get_extractions", return_value={}), \
             mock.patch.object(ae, "load_state", return_value=pushed):
            ae.sync_extraction_index()
        ae.collection_cache.replace_extractions.assert_called_once_with([
            {"source_uuid": SOURCE, "draft_uuid": DRAFT, "pushed_to": "Community MISP",
             "pushed_url": "https://community.example/events/view/" + DRAFT}])

    def test_a_draft_the_list_has_is_not_read_again_and_a_failed_search_changes_nothing(self):
        self.misp.search.return_value = [draft()]
        known = {SOURCE: {"draft": DRAFT, "pushed_to": "X", "pushed_url": "u"}}
        with mock.patch.object(ae.collection_cache, "get_extractions", return_value=known), \
             mock.patch.object(ae, "load_state") as read:
            ae.sync_extraction_index()
        read.assert_not_called()
        self.assertEqual(ae.collection_cache.replace_extractions.call_args.args[0][0]["pushed_to"], "X")
        ae.collection_cache.replace_extractions.reset_mock()
        self.misp.search.return_value = {"errors": (500, "down")}
        with self.assertLogs(ae.logger, "WARNING"):
            ae.sync_extraction_index()
        ae.collection_cache.replace_extractions.assert_not_called()


class Targets(unittest.TestCase):
    def test_only_servers_that_allow_pushing_and_the_scraper_once(self):
        servers = [{"id": "community", "label": "Community MISP", "url": "https://community.example", "api_key": "k", "allow_push": True,
                    "push_credit": True},
                   {"id": "partner", "label": "Partner", "url": "https://partner", "api_key": "k", "allow_reports": True},
                   {"id": "off", "label": "Off", "url": "https://off", "api_key": "k", "allow_push": True,
                    "enabled": False}]
        with mock.patch.object(config, "MISP_SERVERS", servers), \
             mock.patch.object(config, "MISP_WEBAPP_URL", "https://own/"), \
             mock.patch.object(config, "MISP_WEBAPP_KEY", "k"), \
             mock.patch.object(config, "MISP_URL", "https://own"), \
             mock.patch.object(misp_store, "scraper_enabled", return_value=True):
            targets = ae.public_targets()
        self.assertEqual([(t["id"], t["label"], t["own"], t["credit"]) for t in targets],
                         [("zsazsa-store", "MISP webapp store, also the MISP scraper", True, False),
                          ("community", "Community MISP", False, True)])
        self.assertNotIn("api_key", targets[0])


class Editor(unittest.TestCase):
    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.get_event.return_value = draft()
        for patch in (mock.patch.object(misp_store, "_misp", return_value=self.misp),
                      mock.patch.object(ae, "get_draft", side_effect=lambda uuid: draft()),
                      mock.patch.object(ae, "load_state", return_value=state()),
                      mock.patch.object(ae, "save_state"),
                      mock.patch.object(ae.audit, "record")):
            self.enterContext(patch)

    def test_zsazsas_own_tags_are_not_the_analysts(self):
        with self.assertRaisesRegex(ae.ExtractionError, "zsazsa's own tags"):
            ae.edit_tag(DRAFT, {"name": ae.TAG_REVIEW, "remove": True}, "a@b")
        self.misp.untag.assert_not_called()

    def test_the_tlp_is_not_lowered_below_the_articles(self):
        with mock.patch.object(ae, "load_state", return_value=state(source={**state()["source"], "tlp": "amber"})), \
             self.assertRaisesRegex(ae.ExtractionError, "cannot be less strict"):
            ae.edit_tag(DRAFT, {"name": "tlp:green"}, "a@b")

    def test_a_local_tag_is_added_as_one(self):
        self.misp.tag.return_value = {"saved": True}
        ae.edit_tag(DRAFT, {"name": 'workflow:state="ongoing"', "local": True}, "a@b")
        self.misp.tag.assert_called_once_with(DRAFT, 'workflow:state="ongoing"', local=True)
        self.assertIn('workflow:state="ongoing"', ae.save_state.call_args.args[2]["hand_tags"])

    def test_a_cluster_tagged_here_is_stored_in_the_diamond_at_once(self):
        """Not only when the review is opened: an item made there keeps the id
        a review page that is open already gave the next one."""
        self.misp.tag.return_value = {"saved": True}
        self.misp.get_event.return_value = draft(tags=(("tlp:clear", False), ('misp-galaxy:sector="Finance"', False)))
        ae.edit_tag(DRAFT, {"names": ['misp-galaxy:sector="Finance"']}, "a@b")
        saved = ae.save_state.call_args.args[2]
        self.assertEqual([(i["vertex"], i["value"], i["ticked"]) for i in saved["extraction"]["items"]
                          if i.get("added")], [("victim", "Finance", True)])

    def test_a_tag_misp_allows_only_local_is_added_local(self):
        """MISP refused workflow:state="draft" as a global tag with "This tag can
        only be set as a local tag", and the editor showed only that it failed."""
        workflow, tlp = MISPTag(), MISPTag()
        workflow.from_dict(name='workflow:state="draft"', local_only=True)
        tlp.from_dict(name="tlp:red", local_only=False)
        self.misp.search_tags.return_value = [workflow]
        self.misp.tag.return_value = {"saved": True}
        ae.edit_tag(DRAFT, {"name": 'workflow:state="draft"'}, "a@b")
        self.misp.tag.assert_called_once_with(DRAFT, 'workflow:state="draft"', local=True)
        self.assertIn("only way MISP allows it", ae.audit.record.call_args.kwargs["details"])
        self.misp.tags.return_value = [workflow, tlp]
        self.misp.taxonomies.return_value = []
        ae._tag_cache["at"] = 0
        self.addCleanup(ae._tag_cache.update, at=0, tags=[])
        self.assertEqual(ae.tag_suggestions("state"),
                         [{"name": 'workflow:state="draft"', "local_only": True, "taxonomy": False}])

    def test_the_tag_panel_lists_the_enabled_taxonomies_first_and_alone_when_nothing_is_typed(self):
        """The tags of zsazsa's MISP include what feeds left behind, such as
        " Agent Tesla" or "[PAP", which buried the taxonomies."""
        def tag(name):
            found = MISPTag()
            found.from_dict(name=name)
            return found

        def taxonomy(namespace, enabled):
            found = MISPTaxonomy()
            found.from_dict(namespace=namespace, enabled=enabled)
            return found

        self.misp.tags.return_value = [tag(n) for n in ('workflow:todo="review"', "workflow-ish", " Agent Tesla",
                                                         "tlp:red", 'osint:source-type="blog-post"', "PAP:RED")]
        self.misp.taxonomies.return_value = [taxonomy("workflow", True), taxonomy("PAP", True), taxonomy("osint", False)]
        ae._tag_cache["at"] = 0
        self.addCleanup(ae._tag_cache.update, at=0, tags=[])
        self.assertEqual([t["name"] for t in ae.tag_suggestions("")], ["PAP:RED", 'workflow:todo="review"'])
        self.assertEqual([t["name"] for t in ae.tag_suggestions("o")],
                         ['workflow:todo="review"', 'osint:source-type="blog-post"', "workflow-ish"])

    def test_a_picker_adds_and_removes_in_one_change(self):
        self.misp.tag.return_value = {"saved": True}
        self.misp.untag.return_value = {"saved": True}
        self.misp.search_tags.return_value = []
        ae.edit_tag(DRAFT, {"names": ['misp-galaxy:country="belgium"'], "drop": ['misp-galaxy:malpedia="Satacom"']}, "a@b")
        self.misp.tag.assert_called_once_with(DRAFT, 'misp-galaxy:country="belgium"', local=False)
        self.misp.untag.assert_called_once_with(DRAFT, 'misp-galaxy:malpedia="Satacom"')
        self.assertEqual(ae.audit.record.call_count, 1)

    def test_tags_ticked_together_are_added_in_one_change(self):
        """The editor's panels tick several tags or clusters and apply them at once."""
        self.misp.tag.return_value = {"saved": True}
        self.misp.search_tags.return_value = []
        names = ['misp-galaxy:country="belgium"', 'misp-galaxy:sector="Finance"']
        ae.edit_tag(DRAFT, {"names": names}, "a@b")
        self.assertEqual([c.args[1] for c in self.misp.tag.call_args_list], names)
        ae.save_state.assert_called_once()
        self.assertEqual(ae.audit.record.call_count, 1)
        self.assertIn('sector="Finance" added', ae.audit.record.call_args.kwargs["details"])
        with self.assertRaisesRegex(ae.ExtractionError, "zsazsa's own"):
            ae.edit_tag(DRAFT, {"names": ['workflow:todo="review"', ae.TAG_REVIEW]}, "a@b")

    def test_the_original_article_is_not_changed(self):
        e = draft()
        report = e.add_event_report(ae.ORIGINAL_REPORT, "The article")
        with mock.patch.object(ae, "get_draft", return_value=e), \
             self.assertRaisesRegex(ae.ExtractionError, "stays as the scraper stored it"):
            ae.edit_report(DRAFT, {"uuid": report.uuid, "name": ae.ORIGINAL_REPORT, "content": "changed"}, "a@b")
        self.misp.update_event_report.assert_not_called()

    def test_deleting_a_report_without_naming_one_is_refused(self):
        with mock.patch.object(ae, "get_draft", return_value=draft()), \
             self.assertRaisesRegex(ae.ExtractionError, "No such report"):
            ae.edit_report(DRAFT, {"delete": True}, "a@b")
        self.misp.delete_event_report.assert_not_called()

    def test_values_added_one_per_line_are_refanged(self):
        self.misp.add_attribute.return_value = MISPAttribute()
        ae.edit_attribute(DRAFT, {"type": "domain", "value": "evil[.]example\nother[.]example", "to_ids": True}, "a@b")
        sent = [c.args[1] for c in self.misp.add_attribute.call_args_list]
        self.assertEqual([(a.value, a.to_ids, a.category) for a in sent],
                         [("evil.example", True, "Network activity"), ("other.example", True, "Network activity")])

    def test_a_field_moved_to_another_relation_is_saved_as_one(self):
        """The editor lets a field of an object change its relation, and the
        save kept the old relation without a word."""
        e = draft()
        f = next(o for o in e.objects if o.name == "file")
        field = f.attributes[0]
        with mock.patch.object(ae, "get_draft", return_value=e):
            ae.edit_object(DRAFT, {"uuid": f.uuid, "fields": [{"uuid": field.uuid, "relation": "path",
                                                               "value": "C:\\Temp"}]}, "a@b")
        self.misp.delete_attribute.assert_called_once_with(field.uuid)
        sent = self.misp.update_object.call_args.args[0]
        self.assertEqual([(a.object_relation, a.value) for a in sent.attributes], [("path", "C:\\Temp")])

    def test_a_field_changed_in_place_keeps_its_attribute(self):
        e = draft()
        f = next(o for o in e.objects if o.name == "file")
        field = f.attributes[0]
        with mock.patch.object(ae, "get_draft", return_value=e):
            ae.edit_object(DRAFT, {"uuid": f.uuid, "fields": [{"uuid": field.uuid, "relation": "filename",
                                                               "value": "other.msi", "to_ids": True}]}, "a@b")
        self.misp.delete_attribute.assert_not_called()
        sent = self.misp.update_object.call_args.args[0]
        self.assertEqual([(a.uuid, a.value, a.to_ids) for a in sent.attributes], [(field.uuid, "other.msi", True)])

    def test_any_template_pymisp_has_is_offered_and_nothing_else(self):
        """Names with capitals, such as ftm-Person, were refused as unknown."""
        self.assertEqual([ae.template(n)["name"] for n in ("file", "ftm-Person", "ADS")], ["file", "ftm-Person", "ADS"])
        for name in ("", ".", "..", "../file", "file/../file", "no-such-template"):
            self.assertIsNone(ae.template(name), name)
        with mock.patch.object(ae, "get_draft", return_value=draft()), \
             self.assertRaisesRegex(ae.ExtractionError, "Unknown object template"):
            ae.edit_object(DRAFT, {"template": "../file", "fields": [{"relation": "filename", "value": "a"}]}, "a@b")
        self.misp.add_object.assert_not_called()

    def test_a_sharing_group_is_not_offered(self):
        with self.assertRaisesRegex(ae.ExtractionError, "Sharing groups"):
            ae.edit_attribute(DRAFT, {"type": "domain", "value": "evil.example", "distribution": 4}, "a@b")


class Warninglists(unittest.TestCase):
    def test_a_relationship_goes_with_the_indicator_the_warninglist_leaves_out(self):
        """The review showed a relationship with an empty end: its indicator
        had been moved to Left out by the warninglist check."""
        misp = mock.create_autospec(PyMISP, instance=True)
        misp.values_in_warninglist.return_value = {"veriffication-redirect.com": [{"name": "Top 1000 websites"}]}
        extraction = state()["extraction"]
        malware = {**extraction["items"][0], "id": "i2", "vertex": "capability", "kind": "malware",
                   "value": "QuillRAT", "candidate": None, "role": "",
                   "map": {"as": "object", "template": "malware", "fields": [], "label": "malware object"}}
        extraction["items"].append(malware)
        extraction["relationships"] = [{"source": "i2", "type": "communicates-with", "target": "i1", "block": 23,
                                        "reference": True}]
        ae._leave_out_warninglisted(misp, extraction)
        self.assertEqual([i["id"] for i in extraction["items"]], ["i2"])
        self.assertEqual(extraction["left_out"][0]["why"], 'on the warninglist "Top 1000 websites"')
        self.assertEqual(extraction["relationships"], [])


class Items(unittest.TestCase):
    def setUp(self):
        self.misp = mock.create_autospec(PyMISP, instance=True)

    def test_a_ticked_item_is_added_with_to_ids_as_the_analyst_set_it(self):
        s = state()
        s["extraction"]["items"][0]["value"] = "new.example"
        made = MISPAttribute()
        made.from_dict(type="domain", value="new.example", uuid=A1)
        self.misp.add_attribute.return_value = made
        ae._apply_items(self.misp, draft(), s)
        attr = self.misp.add_attribute.call_args.args[1]
        self.assertEqual((attr.value, attr.to_ids), ("new.example", False))
        self.assertEqual(s["made"]["i1"], {"uuid": A1, "ts": None})

    def test_unticked_it_is_deleted_and_to_ids_follows_the_switch(self):
        s = state(made={"i1": {"uuid": A1, "ts": 100}})
        s["extraction"]["items"][0]["to_ids"] = False
        ae._apply_items(self.misp, draft(), s)
        self.assertFalse(self.misp.update_attribute.call_args.args[0].to_ids)
        s["extraction"]["items"][0]["ticked"] = False
        ae._apply_items(self.misp, draft(), s)
        self.misp.delete_attribute.assert_called_once_with(A1)
        self.assertNotIn("i1", s["made"])

    def test_putting_a_value_back_alone_leaves_the_rest_of_the_review_as_it_is(self):
        """The review page puts a value back in the background, without the
        ticks and the title it has not saved yet."""
        s = state(made={"i1": {"uuid": A1, "ts": 100}})
        s["extraction"]["left_out"] = [{"id": "l1", "vertex": "infrastructure", "kind": "domain", "value": "back.example",
                                        "candidate": 2, "role": "", "assertion": "reported", "activity": "a1",
                                        "block": 3, "aliases": [], "why": "the model did not place it in an activity"}]
        self.misp.get_event.return_value = draft()
        self.enterContext(mock.patch.object(misp_store, "_misp", return_value=self.misp))
        with mock.patch.object(ae, "load_state", return_value=s), mock.patch.object(ae, "known", return_value={}), \
             mock.patch.multiple(ae, _diamond=mock.DEFAULT, save_state=mock.DEFAULT), \
             mock.patch.object(misp_store, "_sync_object_attributes"), mock.patch.object(ae.audit, "record"):
            view = ae.save_review(DRAFT, {"put_back": ["l1"]}, "a@b")
        self.assertEqual([(i["value"], i["ticked"], i["to_ids"]) for i in view["extraction"]["items"]],
                         [("veriffication-redirect.com", True, True), ("back.example", False, False)])
        self.assertEqual(view["extraction"]["left_out"], [])
        for write in (self.misp.add_attribute, self.misp.update_attribute, self.misp.delete_attribute,
                      self.misp.update_event):
            write.assert_not_called()

    def test_a_cluster_the_draft_has_from_the_article_is_not_the_models_to_remove(self):
        """China came with the article's context; the model finding China too
        and the analyst unticking it must not take the article's context away."""
        e = draft()
        e.add_tag('misp-galaxy:country="china"')
        s = state()
        s["extraction"]["items"][0]["map"] = {"as": "galaxy", "tag": 'misp-galaxy:country="china"'}
        ae._apply_items(self.misp, e, s)
        self.misp.tag.assert_not_called()
        self.assertEqual(s["made"]["i1"], {"tag": 'misp-galaxy:country="china"', "ts": -1})
        s["extraction"]["items"][0]["ticked"] = False
        ae._apply_items(self.misp, e, s)
        self.misp.untag.assert_not_called()

    def test_extract_again_adds_the_context_the_article_gained_but_not_what_was_removed(self):
        e = draft()
        old = state(source_tags=['misp-galaxy:sector="Gas"'])
        self.misp.get_event.return_value = e
        with mock.patch.object(ae, "load_state", return_value=old), \
             mock.patch.multiple(ae, _apply_items=mock.DEFAULT, _sync_references=mock.DEFAULT, _diamond=mock.DEFAULT,
                                 _attach=mock.DEFAULT, _stamp=mock.DEFAULT, save_state=mock.DEFAULT), \
             mock.patch.object(misp_store, "_sync_object_attributes"):
            ae._extract_again(self.misp, e, [], [], old["source"], old["extraction"], {}, old["meta"],
                              ['misp-galaxy:sector="Gas"', 'misp-galaxy:country="china"'])
            saved = ae.save_state.call_args.args[2]
        self.misp.tag.assert_called_once_with(DRAFT, 'misp-galaxy:country="china"', local=False)
        self.assertEqual(saved["source_tags"], ['misp-galaxy:country="china"', 'misp-galaxy:sector="Gas"'])

    def test_an_element_deleted_in_the_editor_is_unticked_in_the_review(self):
        s = state(made={"i1": {"uuid": "33333333-3333-4333-8333-333333333333", "ts": 100}})
        ae.sync_from_event(draft(), s)
        self.assertFalse(s["extraction"]["items"][0]["ticked"])
        self.assertEqual(s["made"], {})

    def test_a_cluster_tagged_in_the_editor_fills_its_vertex_of_the_diamond(self):
        """A sector and an actor tagged in the editor were on the event, and
        the review's Diamond Model still had no adversary and no victim."""
        e = draft(tags=(("tlp:clear", False), ('misp-galaxy:malpedia="Satacom"', False),
                        ('misp-galaxy:sector="Finance"', False), ('misp-galaxy:threat-actor="APT28"', False),
                        ('workflow:state="ongoing"', True)))
        s = state(hand_tags=['misp-galaxy:sector="Finance"', 'misp-galaxy:threat-actor="APT28"',
                             'workflow:state="ongoing"'])
        ae.sync_from_event(e, s)
        ae.sync_from_event(e, s)
        added = [(i["id"], i["vertex"], i["kind"], i["value"], i["activity"], i["ticked"])
                 for i in s["extraction"]["items"] if i.get("added")]
        self.assertEqual(added, [("i2", "victim", "sector", "Finance", "a1", True),
                                 ("i3", "adversary", "actor", "APT28", "a1", True)])
        self.assertEqual(s["made"]["i3"], {"tag": 'misp-galaxy:threat-actor="APT28"', "ts": None})

    def test_extracting_again_keeps_the_analysts_clusters_in_the_diamond(self):
        e = draft(tags=(("tlp:clear", False), ('misp-galaxy:sector="Finance"', False)))
        old = state(hand_tags=['misp-galaxy:sector="Finance"'])
        self.misp.get_event.return_value = e
        with mock.patch.object(ae, "load_state", return_value=old), \
             mock.patch.multiple(ae, _apply_items=mock.DEFAULT, _sync_references=mock.DEFAULT, _diamond=mock.DEFAULT,
                                 _attach=mock.DEFAULT, _stamp=mock.DEFAULT, save_state=mock.DEFAULT), \
             mock.patch.object(misp_store, "_sync_object_attributes"):
            ae._extract_again(self.misp, e, [], [], old["source"], state()["extraction"], {}, old["meta"])
            written = ae._diamond.call_args.args[2]
        self.assertIn("Finance", [i["value"] for i in written["extraction"]["items"] if i["ticked"]])
        self.misp.untag.assert_not_called()

    def test_an_item_left_out_is_ticked_again_when_its_cluster_is_tagged(self):
        e = draft(tags=(("tlp:clear", False), ('misp-galaxy:threat-actor="APT28"', False)))
        s = state(hand_tags=['misp-galaxy:threat-actor="APT28"'])
        s["extraction"]["items"][0].update(vertex="adversary", ticked=False, map={
            "as": "galaxy", "tag": 'misp-galaxy:threat-actor="APT28"'})
        ae.sync_from_event(e, s)
        self.assertEqual(len(s["extraction"]["items"]), 1)
        self.assertTrue(s["extraction"]["items"][0]["ticked"])

    def test_a_cluster_from_the_editor_unticked_in_the_review_comes_off(self):
        e = draft(tags=(("tlp:clear", False), ('misp-galaxy:sector="Finance"', False)))
        s = state(hand_tags=['misp-galaxy:sector="Finance"'])
        ae.sync_from_event(e, s)
        s["extraction"]["items"][-1]["ticked"] = False
        self.misp.untag.return_value = {}
        ae._apply_items(self.misp, e, s)
        self.misp.untag.assert_called_once_with(DRAFT, 'misp-galaxy:sector="Finance"')
        e = draft(tags=(("tlp:clear", False),))
        ae.sync_from_event(e, s)
        self.assertFalse(s["extraction"]["items"][-1]["ticked"])

    def test_an_object_the_event_has_already_is_not_added_again(self):
        """Extracting again keeps an object the analyst changed. The model
        finding the same file again made a second file object beside it."""
        s = state()
        s["extraction"]["items"][0].update(value="IconEdit2Turb.msi", candidate=None, map={
            "as": "object", "template": "file", "fields": [{"relation": "filename", "value": "IconEdit2Turb.msi"}]})
        e = draft()
        ae._apply_items(self.misp, e, s)
        self.misp.add_object.assert_not_called()
        self.assertEqual(s["made"]["i1"], {"uuid": e.objects[0].uuid, "ts": -1})

    def test_a_reference_the_object_has_already_is_not_added_again(self):
        e = draft()
        f = e.objects[0]
        f.add_reference(A1, "communicates-with")
        s = state(made={"i1": {"uuid": f.uuid, "ts": -1}, "i2": {"uuid": A1, "ts": 100}})
        s["extraction"]["relationships"] = [{"source": "i1", "type": "communicates-with", "target": "i2", "block": 3,
                                             "reference": True}]
        ae._sync_references(self.misp, e, s)
        self.misp.add_object_reference.assert_not_called()
        self.assertEqual(s["references"], {"i1|communicates-with|i2": f.references[0].uuid})

    def test_the_editor_shows_an_object_whose_fields_were_all_deleted_in_misp(self):
        e = draft()
        e.objects[0].attributes[0].deleted = True
        view = ae.editor_view(e)
        self.assertEqual([o["fields"] for o in view["objects"] if o["name"] == "file"], [[]])

    def test_extracting_again_keeps_what_the_analyst_changed(self):
        e = draft()
        e.attributes[1].timestamp = 200  # A2 changed after zsazsa wrote it
        old = state(made={"i1": {"uuid": A1, "ts": 100}, "i2": {"uuid": A2, "ts": 100}})
        self.misp.get_event.return_value = e
        with mock.patch.object(ae, "load_state", return_value=old), \
             mock.patch.object(ae, "_apply_items"), mock.patch.object(ae, "_sync_references"), \
             mock.patch.object(ae, "_diamond"), mock.patch.object(ae, "_attach"), mock.patch.object(ae, "save_state"), \
             mock.patch.object(misp_store, "_sync_object_attributes"):
            ae._extract_again(self.misp, e, [], [], state()["source"], state()["extraction"], {}, state()["meta"])
        self.misp.delete_attribute.assert_called_once_with(A1)


if __name__ == "__main__":
    unittest.main()
