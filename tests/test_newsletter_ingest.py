"""Tests for the shared newsletter ingest helper: what goes to the scraper, and
a Substack redirect replaced by the article it leads to before it goes.

    python -m unittest tests.test_newsletter_ingest
"""

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests

from webapp import newsletter_ingest


class PublishArticles(unittest.TestCase):
    def setUp(self):
        # Every link here counts as public, without a DNS lookup; Refused
        # covers the check itself.
        patcher = mock.patch.object(newsletter_ingest, "is_safe_public_url", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_counts_published_and_no_subscriber(self):
        articles = [
            {"url": "http://a", "title": "A", "section": "Malware", "priority": "critical"},
            {"url": "http://b", "title": "B"},
        ]
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", side_effect=[1, 0]) as pub:
            counts = newsletter_ingest.publish_articles("ETDA CTI Robot", articles)
        self.assertEqual(pub.call_count, 2)
        self.assertEqual(counts, {"published": 2, "failed": 0, "no_subscriber": 1, "refused": 0})

    def test_skips_articles_without_url(self):
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", return_value=1) as pub:
            counts = newsletter_ingest.publish_articles("ETDA CTI Robot", [{"title": "no url"}])
        pub.assert_not_called()
        self.assertEqual(counts["published"], 0)

    def test_publish_failure_counted(self):
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", side_effect=OSError("down")):
            counts = newsletter_ingest.publish_articles("ETDA CTI Robot", [{"url": "http://a"}])
        self.assertEqual(counts, {"published": 0, "failed": 1, "no_subscriber": 0, "refused": 0})

    def test_message_carries_feed_and_section_tags(self):
        captured = {}

        def fake_publish(message):
            captured.update(message)
            return 1

        article = {"url": "http://a", "title": "T", "section": "Vulnerabilities", "priority": "urgent"}
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", side_effect=fake_publish):
            newsletter_ingest.publish_articles("ETDA CTI Robot", [article])
        self.assertEqual(captured["link"], "http://a")
        self.assertEqual(captured["feed"], "ETDA CTI Robot")
        self.assertIn('zsazsa:newsletter-section="vulnerabilities"', captured["feed_tags"])
        self.assertIn('zsazsa:newsletter-priority="urgent"', captured["feed_tags"])

    def test_an_article_keeps_tags_of_its_own(self):
        article = {"url": "http://a", "title": "T", "feed_tags": ['zsazsa:web-search="focus"'], "priority": "urgent"}
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", return_value=1) as pub:
            newsletter_ingest.publish_articles("Web search", [article])
        self.assertEqual(pub.call_args.args[0]["feed_tags"],
                         ['zsazsa:web-search="focus"', 'zsazsa:newsletter-priority="urgent"'])
        self.assertEqual(article["feed_tags"], ['zsazsa:web-search="focus"'])


    def test_the_scraper_dates_an_article_by_the_day_it_was_published(self):
        """In the article's own time zone: it was the 31st where it was written."""
        brussels = timezone(timedelta(hours=1))
        articles = [{"url": "http://a", "published": datetime(2026, 12, 31, 23, 30, tzinfo=brussels)},
                    {"url": "http://b", "published": None}, {"url": "http://c"}]
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish", return_value=1) as pub:
            newsletter_ingest.publish_articles("Belgian Cyber Watch", articles)
        messages = [c.args[0] for c in pub.call_args_list]
        self.assertEqual(messages[0]["published"], "2026-12-31")
        self.assertEqual(["published" in m for m in messages[1:]], [False, False])


class Refused(unittest.TestCase):
    """A newsletter can come from anyone who can mail the mailbox, and the
    scraper fetches what it is sent (GHSA-24wh-h52p-fcgg)."""

    def test_a_link_that_is_not_public_is_not_sent_to_the_scraper(self):
        articles = [{"url": "http://127.0.0.1:8080/admin"}, {"url": "https://news.example.org/a"}]
        with mock.patch.object(newsletter_ingest, "is_safe_public_url",
                               side_effect=lambda url: "127.0.0.1" not in url) as check, \
             mock.patch("webapp.newsletter_ingest.scraper_queue.publish", return_value=1) as pub:
            counts = newsletter_ingest.publish_articles("ETDA CTI Robot", articles)
        self.assertEqual([c.args[0] for c in check.call_args_list],
                         ["http://127.0.0.1:8080/admin", "https://news.example.org/a"])
        self.assertEqual([c.args[0]["link"] for c in pub.call_args_list], ["https://news.example.org/a"])
        self.assertEqual(counts["refused"], 1)
        self.assertEqual(counts["published"], 1)

    def test_the_real_check_refuses_an_internal_address(self):
        """No stand-in here: a literal address needs no DNS lookup."""
        with mock.patch("webapp.newsletter_ingest.scraper_queue.publish") as pub:
            counts = newsletter_ingest.publish_articles("ETDA CTI Robot",
                                                        [{"url": "http://169.254.169.254/latest/meta-data/"}])
        pub.assert_not_called()
        self.assertEqual(counts["refused"], 1)


class ArticlesFromParsed(unittest.TestCase):
    def test_maps_and_drops_urlless(self):
        parsed = {
            "articles": [
                {"primary_url": "http://a", "title": "A", "section": "S", "priority_key": "critical"},
                {"primary_url": "", "title": "no url"},
            ]
        }
        out = newsletter_ingest.articles_from_parsed(parsed)
        self.assertEqual(out, [
            {"url": "http://a", "title": "A", "section": "S", "priority": "critical"},
        ])


def _redirect(location, status=302):
    reply = requests.Response()
    reply.status_code = status
    if location:
        reply.headers["Location"] = location
    return reply


def _substack(test, *replies):
    """A stand-in for the requests session, answering each request in turn."""
    session = mock.create_autospec(requests.Session, instance=True)
    session.__enter__.return_value = session
    session.get.side_effect = replies
    for patcher in (mock.patch.object(newsletter_ingest.requests, "Session", return_value=session),
                    mock.patch.object(newsletter_ingest, "is_safe_public_url", return_value=True)):
        patcher.start()
        test.addCleanup(patcher.stop)
    return session


class FollowSubstackRedirects(unittest.TestCase):
    def test_a_redirect_becomes_the_article_without_what_substack_adds(self):
        session = _substack(self, _redirect("https://www.example.org/news/a?id=7&utm_source=substack&utm_medium=email"))
        article = {"url": "https://substack.com/redirect/abc-123?j=eyJ1IjoxMjN9", "title": "A", "section": "B"}
        self.assertEqual(newsletter_ingest.follow_substack_redirects([article]),
                         [{"url": "https://www.example.org/news/a?id=7", "title": "A", "section": "B"}])
        # Asked without the token that names the reader, and not followed further.
        self.assertEqual(session.get.call_args.args, ("https://substack.com/redirect/abc-123",))
        self.assertEqual(session.get.call_args.kwargs,
                         {"allow_redirects": False, "timeout": newsletter_ingest.REDIRECT_TIMEOUT})

    def test_a_relative_location_is_on_substack(self):
        _substack(self, _redirect("/p/a-post"))
        self.assertEqual(newsletter_ingest.follow_substack_redirects([{"url": "https://substack.com/redirect/x"}]),
                         [{"url": "https://substack.com/p/a-post"}])

    def test_other_links_are_not_asked_for(self):
        session = _substack(self)
        articles = [{"url": "https://www.example.org/a?utm_source=x"}, {"url": "http://[abc/1"},
                    {"url": "https://example.substack.com/redirect/x"}]
        self.assertEqual(newsletter_ingest.follow_substack_redirects(articles), articles)
        session.get.assert_not_called()

    def test_a_redirect_that_answers_otherwise_is_kept_without_the_token(self):
        _substack(self, _redirect(None, status=200), _redirect(None, status=404))
        articles = [{"url": f"https://substack.com/redirect/{n}?j=eyJ"} for n in range(2)]
        with self.assertLogs(newsletter_ingest.logger, "WARNING") as logs:
            followed = newsletter_ingest.follow_substack_redirects(articles)
        self.assertEqual([a["url"] for a in followed], ["https://substack.com/redirect/0", "https://substack.com/redirect/1"])
        self.assertEqual(len(logs.records), 2)
        self.assertNotIn("eyJ", "".join(logs.output))

    def test_when_substack_cannot_be_reached_the_rest_is_not_asked_for(self):
        """Each would wait out its timeout, with the review page waiting on them."""
        session = _substack(self, requests.ConnectTimeout("no answer"))
        articles = [{"url": f"https://substack.com/redirect/{n}"} for n in range(3)]
        with self.assertLogs(newsletter_ingest.logger, "WARNING") as logs:
            followed = newsletter_ingest.follow_substack_redirects(articles)
        self.assertEqual(followed, articles)
        self.assertEqual(session.get.call_count, 1)
        self.assertEqual(len(logs.records), 1)

    def test_a_redirect_that_is_not_public_is_not_asked_for(self):
        session = _substack(self)
        with mock.patch.object(newsletter_ingest, "is_safe_public_url", return_value=False):
            followed = newsletter_ingest.follow_substack_redirects([{"url": "https://substack.com/redirect/x"}])
        self.assertEqual(followed, [{"url": "https://substack.com/redirect/x"}])
        session.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
