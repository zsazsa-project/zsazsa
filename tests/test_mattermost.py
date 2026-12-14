"""Tests for the Mattermost notifier.

Covers what is easy to get wrong when a product is posted: the message
splitter must not lose or truncate content, every part of a split message
names the product's TLP, and a failing webhook must not write its own secret
into the log.

    python -m unittest tests.test_mattermost
"""

import logging
import re
import unittest
from io import StringIO
from unittest import mock

import requests

from notifier import mattermost

_PART_HEADING = re.compile(r"^\*\*Part \d+/\d+\*\*( \| \*\*TLP:[A-Z+]+\*\*)?\n\n")


class Chunking(unittest.TestCase):
    def setUp(self):
        self.sent = []
        patcher = mock.patch.object(
            mattermost, "_post", side_effect=lambda urls, payload, label: self.sent.append(payload["text"]) or True
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _send(self, body, tlp=""):
        mattermost._chunk_and_send([{"url": "https://mm.test/hooks/x"}], body, "label", tlp)
        return [_PART_HEADING.sub("", chunk) for chunk in self.sent]

    def test_a_short_message_goes_out_whole(self):
        self.assertEqual(self._send("hello"), ["hello"])
        self.assertEqual(len(self.sent), 1)

    def test_every_character_survives_the_split(self):
        for body in ("x" * 3501,
                     "z" * 9000,
                     "\n\n".join(f"para {i} " + "y" * 200 for i in range(40)),
                     "\n\n".join(["a" * 50, "b" * 4000, "c" * 50])):
            self.sent.clear()
            delivered = "".join(self._send(body))
            self.assertEqual("".join(body.split()), "".join(delivered.split()))

    def test_the_part_heading_still_leaves_the_chunk_within_budget(self):
        self.sent.clear()
        self._send("z" * 9000, "amber+strict")
        self.assertGreater(len(self.sent), 1)
        for chunk in self.sent:
            self.assertLessEqual(len(chunk), 3500)

    def test_every_part_of_a_split_product_names_its_tlp(self):
        """The classification line was in the first part only, so a later
        part forwarded on its own had no marking at all."""
        self._send("**Classification:** tlp:red\n\n" + "\n\n".join("y" * 1000 for _ in range(8)), "red")
        self.assertGreater(len(self.sent), 1)
        for chunk in self.sent:
            self.assertRegex(chunk, r"^\*\*Part \d+/\d+\*\* \| \*\*TLP:RED\*\*\n\n")

    def test_each_product_hands_its_tlp_to_the_splitter(self):
        product = mock.Mock(tlp="amber", date="2026-12-12", title="", feed_id="F", name="", vea_id="V",
                            cve_id="", der_id="D", tlr_id="T", tap_id="P")
        with mock.patch.object(mattermost, "_active_webhooks", return_value=[{"url": "https://mm.test/hooks/x"}]), \
             mock.patch.object(mattermost, "_chunk_and_send", return_value=True) as send:
            for sender in (mattermost.send_daily_briefing_notification, mattermost.send_indicator_feed_notification,
                           mattermost.send_vea_notification, mattermost.send_detection_eng_request_notification,
                           mattermost.send_threat_landscape_report_notification,
                           mattermost.send_threat_actor_profile_notification):
                sender(product, "body")
            mattermost.send_flash_intel_alert(mock.Mock(id="1"), "FIA-1", "body", tlp="amber")
        self.assertEqual([call.args[3] for call in send.call_args_list], ["amber"] * 7)


class WebhookSecrets(unittest.TestCase):
    """A Mattermost webhook URL's path is its credential."""

    def setUp(self):
        self.buffer = StringIO()
        self.handler = logging.StreamHandler(self.buffer)
        self.logger = logging.getLogger("notifier.mattermost")
        self.logger.addHandler(self.handler)
        self.logger.setLevel(logging.DEBUG)
        self.addCleanup(self.logger.removeHandler, self.handler)

    def test_a_failing_webhook_does_not_log_its_token(self):
        url = "https://mm.example.com/hooks/abcd1234SECRETTOKEN"
        failure = requests.RequestException(
            "Max retries exceeded with url: /hooks/abcd1234SECRETTOKEN"
        )
        with mock.patch.object(mattermost.requests, "post", side_effect=failure):
            mattermost._post([{"url": url}], {"text": "x"}, "FIA-1")

        logged = self.buffer.getvalue()
        self.assertNotIn("abcd1234SECRETTOKEN", logged)
        # The host still has to be there, or the operator cannot tell which
        # channel failed.
        self.assertIn("mm.example.com", logged)

    def test_a_successful_send_names_the_host_only(self):
        url = "https://mm.example.com/hooks/abcd1234SECRETTOKEN"
        with mock.patch.object(mattermost.requests, "post") as post:
            post.return_value.raise_for_status.return_value = None
            mattermost._post([{"url": url}], {"text": "x"}, "FIA-1")

        logged = self.buffer.getvalue()
        self.assertNotIn("abcd1234SECRETTOKEN", logged)
        self.assertIn("mm.example.com", logged)



class DetectionEngineeringRequestHeader(unittest.TestCase):
    def _posted(self, der):
        with mock.patch.object(mattermost, "_active_webhooks", return_value=[{"url": "https://mm.test/hooks/x"}]), \
             mock.patch.object(mattermost, "_chunk_and_send", return_value=True) as send:
            mattermost.send_detection_eng_request_notification(der, "# body", channel_ids=["mm1"])
        return send.call_args[0][1]

    def test_the_header_names_the_request_and_its_title(self):
        body = self._posted(mock.Mock(der_id="DER-00042", title="Detect WMI"))
        self.assertTrue(body.startswith("### :crosshairs: DER-00042: Detection engineering request\n"))
        self.assertIn("**Detect WMI**", body)
        self.assertTrue(body.endswith("# body"))

    def test_an_untitled_request_gets_no_empty_bold_line(self):
        body = self._posted(mock.Mock(der_id="DER-00042", title=""))
        self.assertNotIn("****", body)


if __name__ == "__main__":
    unittest.main()
