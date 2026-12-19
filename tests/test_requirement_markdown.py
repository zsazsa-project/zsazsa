"""PIRs and GIRs as Markdown: the export of their pages, and what the reader of
an import makes of text written by hand. That an export comes back in with
every field is in tests/test_api_v1_requirements.py, with the store.

    python -m unittest tests.test_requirement_markdown
"""

import time
import unittest
from unittest import mock

from pymisp import MISPEvent

from webapp import misp_store
from webapp.requirement_markdown import parse, pick, split_list
from webapp.routes import export


def _pir(**fields):
    event = MISPEvent()
    event.uuid, event.date = "5f0c7a3e-1b2c-4d5e-8f90-a1b2c3d4e5f6", "2026-10-01"
    event.add_object(misp_store._pir_obj({"pir_id": "PIR-001", "question": "Who?", **fields}))
    return misp_store._pir_ns(event)


class ThePageExport(unittest.TestCase):
    def text(self, *pirs):
        with mock.patch.object(misp_store, "list_pirs", return_value=list(pirs)), \
             mock.patch.object(misp_store, "list_stakeholders", return_value=[]):
            return export._pirs_markdown()

    def test_lists_read_as_text_and_the_whole_scope_is_there(self):
        """The decision makers were written as a Python list, and the level,
        the techniques and the sub-questions were left out."""
        text = self.text(_pir(decision_maker=["CISO", "Ann, CFO"], intel_level=["Tactical"], vendor=["Siemens"],
                              mitre_attack_techniques=["Phishing - T1566"],
                              sub_questions=[{"text": "How?", "assigned_to": "Ann", "due_date": ""}]))
        for line in ('- Decision maker: CISO, "Ann, CFO"', "**Intelligence level:** Tactical", "- Vendor: Siemens",
                     "- ATT&CK techniques: Phishing - T1566", "- How? (assigned to Ann)"):
            self.assertIn(f"\n{line}\n", text)

    def test_a_scope_item_that_is_not_in_its_scope_list_is_there(self):
        pir = _pir(vendor=["Siemens"])
        pir.focus_points = [mock.Mock(category="Vendor", value="siemens"), mock.Mock(category="Vendor", value="ABB")]
        self.assertIn("- Vendor: Siemens, ABB\n", self.text(pir))


class Reading(unittest.TestCase):
    def one(self, text, kind="pir"):
        (fields, notes), = parse(kind, text)
        return fields, notes

    def test_a_label_can_be_written_in_several_ways(self):
        for line in ("**Priority:** Must have", "**Priority**: Must have", "Priority: Must have", "- Priority: Must have",
                     "* **priority:** Must have", "### Priority\nMust have", "PRIORITY:\nMust have"):
            with self.subTest(line):
                self.assertEqual(self.one(f"Question: Who?\n{line}"), ({"question": "Who?", "priority": "Must have"}, []))

    def test_a_list_is_on_a_line_or_in_bullets(self):
        for text in ("Threat types: Ransomware, Data leak", "Threats: Ransomware; Data leak",
                     "**Threat types:**\n- Ransomware\n- Data leak", "### Threat types\nRansomware, Data leak",
                     "**Focus points:**\n- [Threat Type] Ransomware\n- [Threat Type] Data leak"):
            with self.subTest(text):
                self.assertEqual(self.one(f"Question: Who?\n{text}")[0]["threat_types"], ["Ransomware", "Data leak"])
        self.assertEqual(split_list('"Korea, Republic of", "say ""hi""", "Foo" gang, -, x'),
                         ["Korea, Republic of", 'say "hi"', '"Foo" gang', "x"])

    def test_the_question_or_topic_needs_no_label(self):
        self.assertEqual(self.one("Who is\nnew?\n\nSome background.\n\n- a point"),
                         ({"question": "Who is\nnew?", "context": "Some background.\n\n- a point"}, []))
        for heading in ("# GIR-001: Ransomware", "## GIR - Ransomware", "Ransomware", "### Ransomware", "Title: Ransomware"):
            with self.subTest(heading):
                self.assertEqual(self.one(heading, "gir")[0], {"topic": "Ransomware"})

    def test_each_heading_or_question_is_a_requirement(self):
        for text in ("# My PIRs\n\n## A\nPriority: Must\n\n## B\nPriority: Must",
                     "# Priority Intelligence Requirements\nExported: 2026-12-19 10:00 UTC\n\n## PIR-001\n\n"
                     "**Question:** A\n\n---\n\n## PIR-002\n\n**Question:** B\n\n---\n",
                     "Question: A\nPriority: Must\nQuestion: B", "```markdown\n## A\nPriority: Must\n## B\n```",
                     "A\n\nPriority: Must\n\n## B"):
            with self.subTest(text):
                self.assertEqual([fields["question"] for fields, _ in parse("pir", text)], ["A", "B"])

    def test_a_field_above_the_question_stays_with_its_own_heading(self):
        text = "## PIR-001\nPriority: Must\nQuestion: A\n\n## PIR-002\nPriority: Could\nQuestion: B"
        self.assertEqual([fields for fields, _ in parse("pir", text)],
                         [{"question": "A", "priority": "Must"}, {"question": "B", "priority": "Could"}])

    def test_a_requirement_of_the_other_kind_is_not_read_as_one_of_this(self):
        for kind, text in (("gir", "# Priority Intelligence Requirements\n\n## PIR-001\n\n**Question:** Who?"),
                           ("pir", "## GIR-001: Ransomware\n\n**Status:** Active")):
            with self.subTest(kind), self.assertRaisesRegex(ValueError, f"not a {kind.upper()}"):
                parse(kind, text)
        self.assertEqual(self.one("Question: Who?\nLevel: Tactical", "gir"),
                         ({"intel_level": ["Tactical"]}, ["Not read: Question: Who?"]))

    def test_a_link_is_text_and_not_a_scope_item(self):
        text = "Question: Who?\nContext: See\n[Vendor](https://a.example) and\n[Threat actor report] of June"
        self.assertEqual(self.one(text), (
            {"question": "Who?", "context": "See\n[Vendor](https://a.example) and\n[Threat actor report] of June"}, []))

    def test_a_date_that_does_not_exist_stays_in_the_sub_question(self):
        text = "Question: Who?\nSub-questions:\n- How? (due 2026-13-45)\n- When? (assigned to Ann, due 2027-01-15)"
        self.assertEqual(self.one(text)[0]["sub_questions"],
                         [{"text": "How? (due 2026-13-45)", "assigned_to": "", "due_date": ""},
                          {"text": "When?", "assigned_to": "Ann", "due_date": "2027-01-15"}])

    def test_a_topic_is_one_line(self):
        self.assertEqual(self.one("Topic: Ransomware\nin Europe", "gir")[0], {"topic": "Ransomware in Europe"})

    def test_a_long_text_is_read_at_once(self):
        """Spaces without an end in a heading or a sub-question, and the lines of
        a long context, took time that grew with their square."""
        for text in ("# a" + " " * 100_000 + "b", "Question: Who?\nSub-questions:\n- (assigned to a" + " " * 100_000 + "b",
                     "Question: Who?\nContext: a\n" + "b\n" * 400_000):
            with self.subTest(text[:20]):
                started = time.monotonic()
                parse("pir", text)
                self.assertLess(time.monotonic() - started, 2)

    def test_what_cannot_be_placed_is_noted(self):
        fields, notes = self.one("## PIR-001: Old title\nQuestion: Who?\nPriority: Must\nColour: red\nstray")
        self.assertEqual(notes, ["Not read: Colour: red", "Not read: stray", "Not read: Old title"])
        # A GIR has no priority, so it is not read as one.
        self.assertEqual(self.one("## GIR-001: A\nStatus: Pending\nPriority: Must", "gir")[1],
                         ["Not read: Priority: Must"])
        self.assertEqual(parse("pir", "# PIRs\n\n"), [])

    def test_a_dash_is_an_empty_field_and_not_the_line_after_it(self):
        self.assertEqual(self.one("Question: Who?\n**Owner:** -\n**Next review:** -\nPriority: Must")[0],
                         {"question": "Who?", "priority": "Must"})

    def test_a_choice_goes_by_a_few_of_its_words_when_they_fit_one_only(self):
        products = ["Flash intel alert", "Daily threat briefing", "Threat landscape report", "Threat actor profile",
                    "Campaign profile"]
        for text, expected in (("flash alerts", "Flash intel alert"), ("threat briefings", "Daily threat briefing"),
                               ("the daily threat briefing by mail", "Daily threat briefing"), ("profile", ""),
                               ("threat", ""), ("", ""), ("novel", "")):
            with self.subTest(text):
                self.assertEqual(pick(text, products), expected)


if __name__ == "__main__":
    unittest.main()
