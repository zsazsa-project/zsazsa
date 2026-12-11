"""Whether a new alert or briefing story tells a story already told.

Only the products that share a CVE or a threat actor with the candidate, an
actor tagged on one and named in the text of the other included, or enough of
the words of their title, are put to the model: a shared topic alone is not the
same story, and every comparison is a model call. A candidate's CVEs are those
of its vulnerability attributes and its article as well as of its summary, and
an earlier alert's those of its summary and what happened. A comparison that
fails raises, for the caller to say so. The earlier ones are those of the last
month, in any state, a rejected one included. A match at the same-story score
or more is the same story; it is left out when it adds nothing, and when the
earlier one was rejected even if it does.

One on the shortlist with the candidate's article, at the same address, is the
same story without new facts, and the model is not asked. An alert's article
addresses are read from its source events, only once it is on the shortlist.

The model is stubbed.

    python -m unittest tests.test_similarity
"""

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from analyser import similarity
from webapp import misp_store

CANDIDATE = similarity.story("e" * 36, "LockBit hits Antwerp port operator",
                             "CVE-2026-1234 was exploited", ["LockBit"])


class Shortlist(unittest.TestCase):
    def compare(self, earlier, matches=()):
        with mock.patch.object(similarity.llm, "compare_stories", return_value=list(matches)) as asked:
            found = similarity.same_story(CANDIDATE, earlier)
        return found, asked

    def test_only_a_resemblance_is_put_to_the_model(self):
        earlier = [similarity.story("FIA-1", "A CVE", "CVE-2026-1234 again"),
                   similarity.story("FIA-2", "An actor", "", ["lockbit"]),
                   similarity.story("FIA-3", "LockBit hits Antwerp port", ""),
                   similarity.story("FIA-4", "Ransomware is on the rise", "Ransomware everywhere")]
        _found, asked = self.compare(earlier)
        self.assertEqual([s["id"] for s in asked.call_args.args[1]], ["FIA-1", "FIA-2", "FIA-3"])

    def test_an_actor_tagged_on_one_and_named_in_the_other_is_a_resemblance(self):
        """The event had no galaxy tag for the actor its article names."""
        untagged = similarity.story("e" * 36, "A new campaign", "Cozy Bear sent the mails")
        with mock.patch.object(similarity.llm, "compare_stories", return_value=[]) as asked:
            similarity.same_story(untagged, [similarity.story("FIA-1", "Phishing wave", "", ["Cozy Bear"])])
            similarity.same_story(similarity.story("e" * 36, "A new campaign", "", ["Cozy Bear"]),
                                  [similarity.story("FIA-2", "Phishing wave", "Cozy Bear again")])
        self.assertEqual(asked.call_count, 2)

    def test_without_one_the_model_is_not_asked(self):
        found, asked = self.compare([similarity.story("FIA-4", "Ransomware is on the rise", "")])
        self.assertIsNone(found)
        asked.assert_not_called()

    def test_the_closest_match_from_the_score_on_is_the_same_story(self):
        earlier = [similarity.story("FIA-1", "A CVE", "CVE-2026-1234"),
                   similarity.story("FIA-2", "An actor", "", ["LockBit"])]
        found, _asked = self.compare(earlier, [{"index": 1, "score": 0.7, "new_facts": False, "reason": "a"},
                                               {"index": 2, "score": 0.9, "new_facts": True, "reason": "b"}])
        self.assertEqual((found["story"]["id"], found["new_facts"]), ("FIA-2", True))

    def test_a_comparison_that_fails_raises(self):
        """Read as no match, the candidate went out without a word that it had
        not been compared; the caller drafts it and says so."""
        with mock.patch.object(similarity.llm, "compare_stories", side_effect=TimeoutError("no answer")), \
             self.assertRaises(TimeoutError):
            similarity.same_story(CANDIDATE, [similarity.story("FIA-1", "A CVE", "CVE-2026-1234")])

    def test_a_loose_resemblance_is_not(self):
        found, _asked = self.compare([similarity.story("FIA-1", "A CVE", "CVE-2026-1234")],
                                     [{"index": 1, "score": 0.5, "new_facts": False, "reason": "Same CVE"}])
        self.assertIsNone(found)

    def test_a_repeat_is_left_out_and_so_is_an_update_of_a_rejected_one(self):
        def found(new_facts, rejected):
            return {"story": {"rejected": rejected}, "new_facts": new_facts, "reason": ""}
        self.assertTrue(similarity.repeats(found(False, False)))
        self.assertFalse(similarity.repeats(found(True, False)))
        self.assertTrue(similarity.repeats(found(True, True)))
        self.assertFalse(similarity.repeats(None))


class Earlier(unittest.TestCase):
    def test_the_alerts_of_the_last_month_in_any_state(self):
        now = datetime.now()
        alerts = [SimpleNamespace(fia_id="FIA-1", title="Recent", summary="", what_happened=["CVE-2026-1001 is used"],
                                  threat_actors=[], review_state="rejected", created_at=now - timedelta(days=3),
                                  source_event_uuids=["s" * 36], source_event_hints={"s" * 36: "scraper"}),
                  SimpleNamespace(fia_id="FIA-2", title="Old", summary="", what_happened=[], threat_actors=[],
                                  review_state="approved", created_at=now - timedelta(days=45),
                                  source_event_uuids=[], source_event_hints={})]
        with mock.patch.object(similarity.misp_store, "list_fias", return_value=alerts):
            found = similarity.recent_alerts()
        self.assertEqual([(s["id"], s["rejected"]) for s in found], [("FIA-1", True)])
        # What happened names the CVEs as often as the summary does.
        self.assertEqual(found[0]["cves"], {"CVE-2026-1001"})
        # Its articles are read from its source events when they are needed, not now.
        self.assertEqual(found[0]["sources"], (["s" * 36], {"s" * 36: "scraper"}))
        self.assertEqual(found[0]["urls"], set())

    def test_only_an_alert_s_scraper_events_are_read_for_their_articles(self):
        """Its events from another MISP server link references, not the one
        article; an older alert has no hint for an event the scraper made."""
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        alert = SimpleNamespace(fia_id="FIA-1", title="T", summary="", what_happened=[], threat_actors=[],
                                review_state="approved", created_at=now,
                                source_event_uuids=["s" * 36, "m" * 36, "o" * 36],
                                source_event_hints={"s" * 36: "scraper", "m" * 36: "community-misp"})
        other = SimpleNamespace(**{**vars(alert), "fia_id": "FIA-2", "source_event_uuids": ["m" * 36]})
        with mock.patch.object(similarity.misp_store, "list_fias", return_value=[alert, other]):
            found = similarity.recent_alerts()
        self.assertEqual(found[0]["sources"][0], ["s" * 36, "o" * 36])
        self.assertIsNone(found[1]["sources"], "nothing to read")

    def test_the_stories_of_the_briefings_of_the_last_month_but_today_s_draft(self):
        today = datetime.now().date()
        briefings = [SimpleNamespace(uuid="d" * 36, date=today.isoformat(), review_state="draft",
                                     stories=[SimpleNamespace(title="Today", content="")]),
                     SimpleNamespace(uuid="p" * 36, date=(today - timedelta(days=2)).isoformat(),
                                     review_state="published",
                                     stories=[SimpleNamespace(title="Before", content="", threat_actors=["APT29"],
                                                              source_url="https://example.org/before/")]),
                     SimpleNamespace(uuid="o" * 36, date=(today - timedelta(days=60)).isoformat(),
                                     review_state="published", stories=[SimpleNamespace(title="Long ago", content="")])]
        with mock.patch.object(similarity.misp_store, "list_briefings", return_value=briefings):
            found = similarity.recent_stories(but=briefings[0])
        self.assertEqual([(s["title"], s["actors"]) for s in found], [("Before", {"apt29"})])
        self.assertEqual(found[0]["urls"], {similarity.address("https://example.org/before")})

    def test_a_briefing_story_from_another_source_has_no_address(self):
        """A story's source_url is the last link of its event, which on another
        MISP server can be a page many events link, such as the NVD's."""
        nvd = "https://nvd.nist.gov/vuln/detail/CVE-2026-1234"
        stories = [SimpleNamespace(title=source or "old", content="", source_url=nvd, source_id=source)
                   for source in ("scraper", "", "community-misp", "webapp")]
        briefing = SimpleNamespace(uuid="p" * 36, date=datetime.now().date().isoformat(), review_state="published",
                                   stories=stories)
        with mock.patch.object(similarity.misp_store, "list_briefings", return_value=[briefing]):
            found = similarity.recent_stories()
        self.assertEqual([bool(s["urls"]) for s in found], [True, True, False, False],
                         "the scraper's, and an older story's without a source_id, which came from the scraper")

    def test_an_event_s_threat_actors_come_from_its_galaxy_tags(self):
        event = SimpleNamespace(uuid="e" * 36, info="An event",
                                tags=[SimpleNamespace(name='misp-galaxy:threat-actor="APT29"'),
                                      SimpleNamespace(name="tlp:clear")])
        self.assertEqual(similarity.event_story(event, "text", "")["actors"], {"apt29"})

    def test_an_event_s_cves_are_those_of_its_attributes_and_article_too(self):
        """Its summary named neither, and the earlier alert on the same CVE was
        not shortlisted."""
        event = SimpleNamespace(uuid="e" * 36, info="A flaw in a VPN", tags=[],
                                attributes=[SimpleNamespace(type="vulnerability", value="CVE-2026-1001")])
        candidate = similarity.event_story(event, "A summary", "The article on CVE-2026-1002.")
        self.assertEqual(candidate["content"], "A summary")
        self.assertEqual(candidate["cves"], {"CVE-2026-1001", "CVE-2026-1002"})
        self.assertEqual(similarity.event_story(event, "", "The article")["content"], "The article")



ARTICLE = "https://therecord.media/russia-europe-sanctions-doppelganger"


def _event(title, links=()):
    return SimpleNamespace(uuid="e" * 36, info=title, tags=[],
                           attributes=[SimpleNamespace(type="link", value=link) for link in links])


class SameArticle(unittest.TestCase):
    def same(self, candidate, earlier, articles=(), new_facts=True):
        """same_story with the model saying the closest is the same story with
        ``new_facts``, and an alert's source events leading to ``articles``."""
        match = [{"index": 1, "score": 0.95, "new_facts": new_facts, "reason": "the model's reason"}]
        with mock.patch.object(similarity.llm, "compare_stories", return_value=match) as asked, \
             mock.patch.object(similarity.misp_store, "source_article_urls", return_value=list(articles)) as read:
            found = similarity.same_story(candidate, earlier)
        return found, asked, read

    def test_one_article_reached_through_two_feeds_is_a_repeat_without_asking_the_model(self):
        """FIA-01820 was drafted as an update of FIA-01777: the scraper read one
        article through two feeds, with "at" and "At" in its title, and the
        model found new facts in the same text."""
        candidate = similarity.event_story(_event(
            "EU Sanctions Pro-Russia Hackers, Two Dozen Staff At Kremlin Disinformation Contractor", [ARTICLE]), "", "", scraped=True)
        alert = similarity.story("FIA-01777", "EU Sanctions Pro-Russia Hackers, Two Dozen Staff at Kremlin "
                                 "Disinformation Contractor", "", sources=(["s" * 36], {"s" * 36: "scraper"}))
        found, asked, read = self.same(candidate, [alert], articles=[ARTICLE])
        asked.assert_not_called()
        read.assert_called_once_with(["s" * 36], {"s" * 36: "scraper"})
        self.assertEqual((found["story"]["id"], found["new_facts"]), ("FIA-01777", False))
        self.assertIn(similarity.address(ARTICLE), found["reason"])
        self.assertTrue(similarity.repeats(found))

    def test_an_address_is_compared_without_what_does_not_change_the_article(self):
        for other in ("https://www.TheRecord.media/russia-europe-sanctions-doppelganger/",
                      ARTICLE + "?utm_source=rss&utm_medium=feed", ARTICLE + "#comments", ARTICLE.replace("https", "HTTPS")):
            with self.subTest(other):
                self.assertEqual(similarity.address(other), similarity.address(ARTICLE))
        self.assertNotEqual(similarity.address(ARTICLE + "?page=2"), similarity.address(ARTICLE))
        self.assertNotEqual(similarity.address("https://therecord.media/another-story"), similarity.address(ARTICLE))
        for not_web in ("", None, "mailto:someone@example.org", "therecord.media/russia", "ftp://example.org/file",
                        "http://[::1/broken"):
            self.assertEqual(similarity.address(not_web), "", not_web)

    def test_a_briefing_story_and_an_alert_drafted_in_the_run_have_their_address_already(self):
        candidate = similarity.event_story(_event("LockBit hits Antwerp port", [ARTICLE]), "", "", scraped=True)
        for earlier in (similarity.story("the briefing of 2026-11-16", "LockBit hits Antwerp port", "", urls=[ARTICLE]),
                        similarity.event_story(_event("LockBit hits Antwerp port", [ARTICLE + "/"]), "", "", scraped=True)):
            with self.subTest(earlier["id"]):
                found, asked, read = self.same(candidate, [earlier])
                asked.assert_not_called()
                read.assert_not_called()
                self.assertFalse(found["new_facts"])

    def test_another_article_is_still_put_to_the_model(self):
        candidate = similarity.event_story(_event("LockBit hits Antwerp port", [ARTICLE]), "", "", scraped=True)
        alert = similarity.story("FIA-1", "LockBit hits Antwerp port", "", sources=(["s" * 36], {}))
        found, asked, _read = self.same(candidate, [alert], articles=["https://example.org/another-write-up"])
        asked.assert_called_once()
        self.assertEqual((found["new_facts"], found["reason"]), (True, "the model's reason"))

    def test_a_candidate_without_an_article_does_not_read_the_alerts_source_events(self):
        candidate = similarity.event_story(_event("LockBit hits Antwerp port"), "", "", scraped=True)
        alert = similarity.story("FIA-1", "LockBit hits Antwerp port", "", sources=(["s" * 36], {}))
        _found, asked, read = self.same(candidate, [alert], articles=[ARTICLE])
        read.assert_not_called()
        asked.assert_called_once()

    def test_an_alert_off_the_shortlist_is_not_read_and_one_on_it_is_read_once(self):
        alert = similarity.story("FIA-1", "LockBit hits Antwerp port", "", sources=(["s" * 36], {}))
        unrelated = similarity.story("FIA-2", "Ransomware is on the rise", "", sources=(["u" * 36], {}))
        with mock.patch.object(similarity.llm, "compare_stories", return_value=[]), \
             mock.patch.object(similarity.misp_store, "source_article_urls", return_value=[]) as read:
            for title in ("LockBit hits Antwerp port", "LockBit hits Antwerp port again"):
                similarity.same_story(similarity.event_story(_event(title, [ARTICLE]), "", "", scraped=True), [alert, unrelated])
        read.assert_called_once_with(["s" * 36], {})

    def test_a_malformed_link_makes_no_address_rather_than_an_error(self):
        """The alert step compares each event outside the try it compares the
        others in, so one bad link from a feed would end the run."""
        story = similarity.event_story(_event("LockBit hits Antwerp port", ["http://[::1/broken"]), "", "", scraped=True)
        self.assertEqual(story["urls"], set())

    def test_an_indicator_url_is_not_the_article(self):
        """On an event from another MISP server a url attribute is an
        indicator, and two stories of one actor can share one. The article is a
        link attribute, as the scraper and the collection entries record it."""
        event = _event("LockBit hits Antwerp port")
        event.attributes.append(SimpleNamespace(type="url", value="http://bad.example/x"))
        candidate = similarity.event_story(event, "", "", scraped=True)
        self.assertEqual(candidate["urls"], set())
        alert = similarity.story("FIA-1", "LockBit hits Antwerp port", "", urls=["http://bad.example/x"])
        found, asked, _read = self.same(candidate, [alert])
        asked.assert_called_once()
        self.assertTrue(found["new_facts"])

    def test_only_a_scraper_event_is_compared_by_address(self):
        """An event from another MISP server or a manual entry links references,
        which other stories link too, such as the vendor advisory of a CVE.
        Only the scraper links the one article it made the event from."""
        advisory = "https://vendor.example/advisory/123"
        event = _event("Exploitation of CVE-2026-1234", [advisory])
        self.assertEqual(similarity.event_story(event, "", "")["urls"], set())
        alert = similarity.story("FIA-1", "Exploitation of CVE-2026-1234", "", urls=[advisory])
        found, asked, _read = self.same(similarity.event_story(event, "", ""), [alert])
        asked.assert_called_once()
        self.assertTrue(found["new_facts"])

    def test_a_feed_without_a_feed_ending_is_not_taken_for_the_article(self):
        """The scraper links the feed first, and a feed such as Feedburner's
        has no ending to know it by."""
        event = _event("LockBit hits Antwerp port", ["https://feeds.feedburner.com/TheHackersNews", ARTICLE])
        self.assertEqual(similarity.event_story(event, "", "", scraped=True)["urls"], {similarity.address(ARTICLE)})

    def test_an_article_over_http_and_https_is_one_address(self):
        self.assertEqual(similarity.address(ARTICLE.replace("https:", "http:")), similarity.address(ARTICLE))

    def test_the_feed_is_not_the_article(self):
        """A scraper event has the feed's address before the article's, and two
        articles of one feed are not one story."""
        for feed in ("https://therecord.media/feed.xml", "https://therecord.media/feed/", "https://example.org/rss"):
            event = _event("LockBit hits Antwerp port", [feed, ARTICLE])
            self.assertEqual(similarity.event_story(event, "", "", scraped=True)["urls"], {similarity.address(ARTICLE)}, feed)


class SourceArticleUrls(unittest.TestCase):
    def test_each_source_event_s_article_without_its_feed_indicators_or_duplicates(self):
        events = [{"attributes": [{"type": "link", "value": "https://example.org/feed.rss"},
                                  {"type": "link", "value": ARTICLE}, {"type": "comment", "value": "Blog title"}]},
                  {"attributes": [{"type": "link", "value": "https://feeds.feedburner.com/TheHackersNews"},
                                  {"type": "link", "value": ARTICLE}]},
                  {"attributes": [{"type": "url", "value": "http://bad.example/x"}]},
                  {"attributes": [{"type": "text", "value": "no link"}]}]
        with mock.patch.object(similarity.misp_store, "fetch_source_events", return_value=events) as fetch:
            self.assertEqual(misp_store.source_article_urls(["s" * 36], {"s" * 36: "scraper"}), [ARTICLE])
        fetch.assert_called_once_with(["s" * 36], {"s" * 36: "scraper"}, strict_source=True)

    def test_the_article_link_shown_for_an_event_is_not_its_feed(self):
        """extract_source_url, which Data collection and a briefing story link
        to, knows a feed by the same endings, a feed linked last included."""
        for feed in ("https://therecord.media/feed/", "https://example.org/rss", "https://example.org/feed.xml?x=1"):
            event = _event("LockBit hits Antwerp port", [ARTICLE, feed])
            self.assertEqual(misp_store.extract_source_url(event), ARTICLE, feed)
        self.assertEqual(misp_store.extract_source_url(_event("No links")), "")

    def test_events_that_cannot_be_read_give_no_address_rather_than_an_error(self):
        with mock.patch.object(similarity.misp_store, "fetch_source_events", side_effect=RuntimeError("MISP down")), \
             self.assertLogs(misp_store.logger, level="WARNING"):
            self.assertEqual(misp_store.source_article_urls(["s" * 36]), [])
        self.assertEqual(misp_store.source_article_urls([]), [])


if __name__ == "__main__":
    unittest.main()
