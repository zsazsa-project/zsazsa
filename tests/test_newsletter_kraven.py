"""Tests for the Kraven Security "Triaging the Week" parser.

The post is a Substack newsletter, and its stories are told apart by a marker
rather than by layout. The same edition reaches the parser as the plain text of
the mail, as converted HTML where the whole post can be one line, as the source
of the mail pasted into the importer, and as a copy pasted out of a mail client
that has lost the links. tests/data/kraven_newsletter.eml is a real edition cut
to two themes, with the subscriber's tracking removed.

    python -m unittest tests.test_newsletter_kraven
"""

import email
import os
import re
import textwrap
import unittest
from email.message import EmailMessage

from core import imap_collector
from webapp import newsletter_parsers as parsers
from webapp.routes import data_collection
from tests.test_newsletter_real_mail import DATA, _html_only, _load

SOURCE = "Kraven Security"
EML = os.path.join(DATA, "kraven_newsletter.eml")


def _mail():
    return _load("kraven_newsletter.eml")


class PlainText(unittest.TestCase):
    def setUp(self):
        self.parsed = parsers.parse(SOURCE, imap_collector.extract_body(_mail()))
        self.articles = self.parsed["articles"]

    def test_every_story_is_found_and_the_recommendations_are_not(self):
        self.assertEqual(len(self.articles), 8)
        self.assertFalse([a for a in self.articles if "Inventory your" in a["title"]])

    def test_the_theme_is_the_section(self):
        self.assertEqual([a["section"] for a in self.articles],
                         ["The Post-Quantum Clock Speeds Up"] * 3 + ["Autonomous AI Offense Goes Mainstream"] * 5)

    def test_title_publisher_and_summary_are_told_apart(self):
        first = self.articles[0]
        self.assertEqual(first["title"], "AI Models Uncover Inherent Mathematical Weaknesses in Internet Cryptography")
        self.assertEqual(first["source"], "Anthropic")
        self.assertTrue(first["intro"].startswith("Separately, Anthropic and OpenAI"), first["intro"])

    def test_a_title_with_brackets_and_a_colon_survives(self):
        titles = [a["title"] for a in self.articles]
        self.assertIn("ClickFix Campaign Hijacks Legitimate AI Coding Agent (OpenCode) to Steal Crypto & Session Data", titles)
        self.assertTrue(any(t.startswith("Open-Weight AI Reaches June 2026 Cyber Frontier: Kimi") for t in titles))

    def test_the_story_link_is_the_primary_url(self):
        self.assertTrue(self.articles[0]["primary_url"].startswith("https://substack.com/redirect/a7530ddc"))
        self.assertTrue(all(a["primary_url"].startswith("https://") for a in self.articles))

    def test_a_threat_hunting_package_is_a_related_link_not_the_summary(self):
        fbi = next(a for a in self.articles if a["source"] == "FBI")
        self.assertEqual(len(fbi["related_urls"]), 1)
        self.assertNotIn("Threat Hunting", fbi["intro"])
        self.assertEqual(self.articles[0]["related_urls"], [])

    def test_the_post_is_named_and_nothing_is_invented(self):
        self.assertEqual(self.parsed["report_title"], "Triaging the week 147")
        self.assertEqual(self.parsed["tlp"], "")
        for article in self.articles:
            self.assertEqual(article["priority_key"], "")


class OtherShapes(unittest.TestCase):
    def setUp(self):
        self.expected = parsers.parse(SOURCE, imap_collector.extract_body(_mail()))["articles"]

    def test_converted_html_gives_the_same_articles(self):
        """Markdown from the HTML part has the whole post in one table cell."""
        body = imap_collector.extract_body(_html_only(_mail()))
        self.assertEqual(parsers.parse(SOURCE, body)["articles"], self.expected)

    def test_the_source_of_the_mail_pasted_in_gives_the_same_articles(self):
        with open(EML, encoding="utf-8") as fh:
            parsed = parsers.parse(SOURCE, fh.read())
        self.assertEqual(parsed["articles"], self.expected)
        self.assertEqual(parsed["report_title"], "Triaging the Week 147")

    def test_a_quoted_forward_gives_the_same_articles(self):
        body = imap_collector.extract_body(_mail())
        quoted = "Begin forwarded message:\nSubject: Triaging the Week 147\n\n" + \
                 "\n".join("> " + line for line in body.split("\n"))
        parsed = parsers.parse(SOURCE, quoted)
        self.assertEqual(parsed["articles"], self.expected)
        self.assertEqual(parsed["report_title"], "Triaging the Week 147")

    def _forward(self):
        """The mail as a client forwards it inline: its own subject and body, with
        the original's header block above the newsletter."""
        original = _mail()
        header = ("---------- Forwarded message ---------\n"
                  "From: Kraven Security <kravensecurity+triaging-the-week@substack.com>\n"
                  "Subject: Triaging the Week 147\nTo: <me@example.org>\n\n")
        fwd = EmailMessage()
        fwd["Subject"] = "Fwd: " + original["Subject"]
        fwd.set_content("Worth a read\n\n" + header + imap_collector.extract_body(original))
        return fwd

    def test_an_inline_forward_read_by_the_collector_gives_the_same_articles(self):
        body = imap_collector.extract_body(email.message_from_bytes(self._forward().as_bytes()))
        self.assertEqual(parsers.parse(SOURCE, body)["articles"], self.expected)

    def test_the_whole_forward_pasted_in_names_the_post_without_fwd(self):
        parsed = parsers.parse(SOURCE, self._forward().as_string())
        self.assertEqual(parsed["articles"], self.expected)
        self.assertEqual(parsed["report_title"], "Triaging the Week 147")

    def test_links_in_angle_brackets_are_read(self):
        """A client that writes the plain text of a forward puts the link as <url>."""
        body = re.sub(r"\[ (\S+) \]", r"<\1>", imap_collector.extract_body(_mail()))
        self.assertEqual(parsers.parse(SOURCE, body)["articles"], self.expected)

    def test_a_story_wrapped_over_lines_is_one_article(self):
        body = "\n".join(textwrap.fill(line, 78, break_on_hyphens=False, break_long_words=False)
                         for line in imap_collector.extract_body(_mail()).split("\n"))
        self.assertEqual(parsers.parse(SOURCE, body)["articles"], self.expected)

    def test_a_copy_without_links_still_splits_title_publisher_and_summary(self):
        """Pasted out of a mail client the links are gone, and a title can hold
        brackets and a dash of its own."""
        text = ("Theme 1: Zero-Days\nStories\n"
                "\U0001F5DE\ufe0f Exchange Zero-Day (CVE-2026-1) Exploited - Again (Microsoft) - "
                "An XSS flaw - it runs script. \U0001F50E Threat Hunting Package\n")
        [article] = parsers.parse(SOURCE, text)["articles"]
        self.assertEqual(article["title"], "Exchange Zero-Day (CVE-2026-1) Exploited - Again")
        self.assertEqual(article["source"], "Microsoft")
        self.assertEqual(article["intro"], "An XSS flaw - it runs script.")
        self.assertEqual(article["primary_url"], "")
        self.assertEqual(article["section"], "Zero-Days")


class Boundaries(unittest.TestCase):
    def test_a_line_without_the_marker_is_not_a_story(self):
        """Without the marker a line is prose, whatever it looks like."""
        text = "Theme 1: A\nStories\nA title [ https://example.org/a ] (Pub) - Summary.\n"
        self.assertEqual(parsers.parse(SOURCE, text)["articles"], [])

    def test_the_subscriber_token_is_dropped_from_a_substack_link(self):
        """A real mail's links end in ?j=, which names the subscriber. The redirect
        works without it, and the link is stored in MISP events that are shared."""
        text = ("Theme 1: A\nStories\n\U0001F5DE A title [ https://substack.com/redirect/abc-123?j=eyJ1IjoxMjN9 ] "
                "(Pub) - Summary. \U0001F50E Threat Hunting Package "
                "[ https://substack.com/redirect/def-456?j=eyJ1IjoxMjN9 ]\n")
        article = parsers.parse(SOURCE, text)["articles"][0]
        self.assertEqual(article["primary_url"], "https://substack.com/redirect/abc-123")
        self.assertEqual(article["related_urls"], ["https://substack.com/redirect/def-456"])

    def test_a_link_elsewhere_keeps_its_query(self):
        text = "Theme 1: A\nStories\n\U0001F5DE A title [ https://example.org/a?id=7 ] (Pub) - Summary.\n"
        self.assertEqual(parsers.parse(SOURCE, text)["articles"][0]["primary_url"], "https://example.org/a?id=7")

    def test_empty_input_does_not_raise(self):
        self.assertEqual(parsers.parse(SOURCE, "")["articles"], [])

    def test_the_source_is_selectable_and_named_in_the_review_list(self):
        self.assertIn(SOURCE, parsers.available_sources())
        articles = data_collection._number_articles([
            {"primary_url": "https://substack.com/redirect/x", "source": "FBI"},
            {"primary_url": "https://www.example.org/a"}])
        self.assertEqual([a["site"] for a in articles], ["FBI", "example.org"])


if __name__ == "__main__":
    unittest.main()
