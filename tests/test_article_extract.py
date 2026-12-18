"""Reading an article into the parts of a MISP event (core.article_extract).

Pins how an article is cut into blocks and the page around it marked as
furniture, which indicators become candidates, and what check() keeps of the
model's answer, however it is malformed: a value needs a block of the article that says it, a name
becomes a galaxy tag only when a galaxy has it, an indicator only when the
patterns found it in the article, and what is left out says why and can be put
back. A CVE that is only in the site's "Top Stories" list is never part of
the article. Offline: the galaxies are fixtures.

    python -m unittest tests.test_article_extract
"""

import unittest

from core import article_extract as ax

ARTICLE = """**

Contact/Tip Us

****

Follow Us On Social Media

# ROMULUS ClickFix Attacks Deliver RAT

**Ravie Lakshmanan**Nov 20, 2026Malware

Threat actors use the **ROMULUS** delivery platform to deliver CNCMachineRMS.

"ROMULUS distributes CNCMachineRMS and Legion Loader (aka Satacom downloader)," Blackpoint Cyber said on blackpointcyber.com.

A malicious MSI installer ("IconEdit2Turb.msi") runs a DLL. CNCMachineRMS was earlier delivered via BabaDeda Loader.

The campaigns:

* Use a spoofed Amazon login page ("orders-amazon[.]com[.]advancedfences[.]com") to deliver Lumma Stealer.
* Use a typosquatted domain ("veriffication-redirect[.]com") with a fake prompt.

Found this article interesting? Follow us on Google News.

SHARE

⚡ Top Stories This Week

Critical Pre-Auth MongoDB Flaw (CVE-2026-118383) Can Crash Lagging Servers on Failover
"""

KNOWN = {
    "actors": ax.galaxy_index({"STAC5143": 'misp-galaxy:threat-actor="STAC5143"'}),
    "malware": ax.galaxy_index({"Satacom": 'misp-galaxy:malpedia="Satacom"',
                                "Babadeda": 'misp-galaxy:malpedia="Babadeda"',
                                "Lumma Stealer": 'misp-galaxy:malpedia="Lumma Stealer"'}),
    "sectors": ax.galaxy_index({"Finance": 'misp-galaxy:sector="Finance"'}),
    "countries": ax.galaxy_index({"Belgium": 'misp-galaxy:country="belgium"'}),
    "techniques": {"T1204.004": ("Malicious Copy and Paste - T1204.004",
                                 'misp-galaxy:mitre-attack-pattern="Malicious Copy and Paste - T1204.004"')},
}


def article():
    blocks = ax.cut(ARTICLE)
    ax.mark_furniture(blocks, "ROMULUS ClickFix Attacks Deliver RAT")
    return blocks, ax.candidates(blocks)


def block_of(blocks, text):
    return next(b["id"] for b in blocks if text in b["text"])


class Blocks(unittest.TestCase):
    def test_headings_paragraphs_and_list_items_are_blocks_without_markup(self):
        blocks, _ = article()
        kinds = {b["text"]: b["kind"] for b in blocks}
        self.assertEqual(kinds["ROMULUS ClickFix Attacks Deliver RAT"], "h")
        self.assertIn("Ravie LakshmananNov 20, 2026Malware", kinds)
        self.assertTrue(any(k == "li" and "Amazon" in t for t, k in kinds.items()))
        self.assertFalse(any("**" in t or "" in t for t in kinds))
        self.assertEqual([b["id"] for b in blocks], list(range(1, len(blocks) + 1)))

    def test_the_page_around_the_article_is_furniture(self):
        blocks, _ = article()
        furniture = [b["text"] for b in blocks if b["furniture"]]
        self.assertIn("Contact/Tip Us", furniture)
        self.assertIn("Found this article interesting? Follow us on Google News.", furniture)
        self.assertTrue(any("MongoDB" in t for t in furniture))
        self.assertFalse(any("ROMULUS" in t for t in furniture))

    def test_a_heading_without_latin_letters_is_not_the_title(self):
        """Its name compares as an empty string, which every title starts
        with, so the site's own heading was taken for the article's."""
        blocks = ax.cut("# Новости\n\nThe site's menu.\n\n# ROMULUS ClickFix Attacks\n\nThe article.\n\n"
                        "More of it.\n\nAnd more.\n\nThe end.\n")
        start, _ = ax.mark_furniture(blocks, "ROMULUS ClickFix Attacks")
        self.assertEqual(blocks[start]["text"], "ROMULUS ClickFix Attacks")

    def test_a_page_without_a_title_or_trailer_is_all_article(self):
        blocks = ax.cut("One paragraph.\n\nAnother paragraph.")
        self.assertEqual(ax.mark_furniture(blocks, "Something else"), (0, 2))
        self.assertFalse(any(b["furniture"] for b in blocks))

    def test_candidates_are_refanged_and_one_only_in_the_furniture_is_marked(self):
        blocks, cands = article()
        by_value = {c["value"]: c for c in cands}
        self.assertEqual(by_value["orders-amazon.com.advancedfences.com"]["written"],
                         "orders-amazon[.]com[.]advancedfences[.]com")
        self.assertFalse(by_value["veriffication-redirect.com"]["furniture"])
        self.assertTrue(by_value["CVE-2026-118383"]["furniture"])

    def test_the_model_reads_neither_the_furniture_nor_its_candidates(self):
        blocks, cands = article()
        text = ax.model_text({"title": "t", "source": "s", "date": "d"}, blocks, cands)
        self.assertIn("ROMULUS", text)
        self.assertNotIn("MongoDB", text)
        self.assertNotIn("CVE-2026-118383", text)
        self.assertNotIn("Contact/Tip Us", text)


class Check(unittest.TestCase):
    def setUp(self):
        self.blocks, self.cands = article()
        self.n = {c["value"]: c["n"] for c in self.cands}
        self.b = lambda text: block_of(self.blocks, text)

    def answer(self, **parts):
        base = {"title": "ROMULUS delivers CNCMachineRMS", "summary": "Blackpoint Cyber reports.",
                "activities": [{"id": "a1", "name": "ROMULUS", "main": True}, {"id": "a2", "name": "Amazon lure"}]}
        return {**base, **parts}

    def check(self, **parts):
        return ax.check(self.answer(**parts), self.blocks, self.cands, KNOWN)

    def item(self, result, value):
        return next(i for i in result["items"] if i["value"] == value)

    def left(self, result, value):
        return next(i for i in result["left_out"] if i["value"] == value)

    def test_a_number_written_with_another_digit_is_no_reference_rather_than_a_crash(self):
        """"²" passed isdigit() and int() refused it, so the extraction stopped
        on a model answer instead of leaving the item out."""
        r = self.check(infrastructure=[{"candidate": "²", "role": "lure", "assertion": "observed",
                                        "activity": "a2", "block": "1"}])
        self.assertNotIn("orders-amazon.com.advancedfences.com", [i["value"] for i in r["items"]])

    def test_an_indicator_the_patterns_found_becomes_an_attribute_with_to_ids_on(self):
        r = self.check(infrastructure=[{"candidate": self.n["orders-amazon.com.advancedfences.com"], "role": "lure",
                                        "assertion": "observed", "activity": "a2", "block": 1}])
        item = self.item(r, "orders-amazon.com.advancedfences.com")
        self.assertEqual(item["map"], {"as": "attribute", "type": "domain", "category": "Network activity",
                                       "label": "domain attribute"})
        self.assertTrue(item["to_ids"])
        self.assertTrue(item["ticked"])
        self.assertEqual(item["block"], self.b("Amazon"), "the block is the one the candidate is in")

    def test_only_an_observed_or_reported_indicator_starts_with_to_ids_on(self):
        n = self.n["orders-amazon.com.advancedfences.com"]
        for assertion, on in (("observed", True), ("reported", True), ("suspected", False), ("historical", False)):
            with self.subTest(assertion):
                r = self.check(infrastructure=[{"candidate": n, "role": "lure", "assertion": assertion}])
                self.assertEqual(self.item(r, "orders-amazon.com.advancedfences.com")["to_ids"], on)
        r = self.check(capability=[{"value": "IconEdit2Turb.msi", "kind": "filename", "assertion": "observed",
                                    "block": self.b("IconEdit2Turb")}])
        self.assertFalse(self.item(r, "IconEdit2Turb.msi")["to_ids"], "a name the model read is no indicator")

    def test_a_link_to_the_research_the_article_cites_starts_with_to_ids_off(self):
        blocks = ax.cut("# New stealer\n\nThe details are on hxxps://research[.]example/stealer for defenders.\n")
        cands = ax.candidates(blocks)
        url = next(c for c in cands if c["kind"] == "url")
        r = ax.check(self.answer(infrastructure=[{"candidate": url["n"], "role": "reference",
                                                  "assertion": "reported"}]), blocks, cands, KNOWN)
        self.assertEqual(r["items"][0]["map"]["type"], "link")
        self.assertFalse(r["items"][0]["to_ids"])

    def test_an_indicator_the_model_names_itself_never_becomes_an_attribute(self):
        """A domain written plainly is no candidate, so the model naming it makes a line of the report."""
        self.assertNotIn("blackpointcyber.com", self.n)
        r = self.check(infrastructure=[{"value": "blackpointcyber.com", "kind": "host", "role": "c2",
                                        "block": self.b("Legion")}])
        self.assertEqual(self.item(r, "blackpointcyber.com")["map"]["as"], "report")

    def test_a_name_in_a_galaxy_becomes_its_tag_also_by_an_alias_or_without_loader(self):
        r = self.check(capability=[
            {"value": "Legion Loader", "kind": "malware", "aliases": ["Satacom downloader"], "block": self.b("Legion")},
            {"value": "BabaDeda Loader", "kind": "malware", "assertion": "historical", "block": self.b("BabaDeda")},
            {"value": "Lumma Stealer", "kind": "malware", "activity": "a2", "block": self.b("Amazon")}])
        self.assertEqual(self.item(r, "Legion Loader")["map"]["tag"], 'misp-galaxy:malpedia="Satacom"')
        self.assertEqual(self.item(r, "BabaDeda Loader")["map"]["tag"], 'misp-galaxy:malpedia="Babadeda"')
        self.assertFalse(self.item(r, "BabaDeda Loader")["ticked"], "historical starts unticked")
        self.assertEqual(self.item(r, "Lumma Stealer")["activity"], "a2")

    def test_a_name_in_no_galaxy_becomes_an_object_never_a_tag(self):
        r = self.check(adversary=[{"value": "ROMULUS", "kind": "service", "assertion": "suspected",
                                   "block": self.b("delivery platform")}],
                       capability=[{"value": "CNCMachineRMS", "kind": "malware", "block": self.b("delivery platform")}])
        self.assertEqual(self.item(r, "ROMULUS")["map"]["template"], "intrusion-set")
        self.assertTrue(self.item(r, "ROMULUS")["ticked"], "a suspicion that is no tag starts ticked")
        malware = self.item(r, "CNCMachineRMS")["map"]
        self.assertEqual((malware["template"], malware["new"]), ("malware", True))
        self.assertIn({"relation": "is_family", "value": True}, malware["fields"])

    def test_a_filename_is_a_file_object_only_when_its_block_says_it(self):
        r = self.check(capability=[
            {"value": "IconEdit2Turb.msi", "kind": "filename", "assertion": "observed", "block": self.b("IconEdit2Turb")},
            {"value": "dropper.exe", "kind": "filename", "block": self.b("IconEdit2Turb")}])
        self.assertEqual(self.item(r, "IconEdit2Turb.msi")["map"]["template"], "file")
        self.assertEqual(self.left(r, "dropper.exe")["why"], "no block of the article says it")

    def test_a_technique_needs_the_attack_galaxy(self):
        r = self.check(capability=[{"value": "T1204.004", "kind": "technique", "block": self.b("delivery platform")},
                                   {"value": "T9999", "kind": "technique", "block": self.b("delivery platform")}])
        self.assertEqual(self.item(r, "T1204.004")["map"]["as"], "galaxy")
        self.assertEqual(self.left(r, "T9999")["why"], "not a technique of the MISP ATT&CK galaxy")

    def test_a_value_without_a_block_of_the_article_is_left_out(self):
        furniture = next(b["id"] for b in self.blocks if b["furniture"] and "MongoDB" in b["text"])
        r = self.check(capability=[{"value": "MongoDB", "kind": "tool", "block": furniture},
                                   {"value": "Black Basta", "kind": "malware"},
                                   {"value": "T1204.004", "kind": "technique"}])
        self.assertIn("only in the page furniture", self.left(r, "MongoDB")["why"])
        self.assertEqual(self.left(r, "Black Basta")["why"], "no block of the article says it")
        self.assertEqual(self.left(r, "T1204.004")["why"], "no block of the article says it")

    def test_a_name_without_its_block_gets_the_first_block_that_writes_it(self):
        """Models often leave the block out or miscount; the article still has to say it."""
        r = self.check(capability=[{"value": "CNCMachineRMS", "kind": "malware"},
                                   {"value": "IconEdit2Turb.msi", "kind": "filename", "block": self.b("Amazon")}])
        self.assertEqual(self.item(r, "CNCMachineRMS")["block"], self.b("delivery platform"))
        self.assertEqual(self.item(r, "IconEdit2Turb.msi")["block"], self.b("IconEdit2Turb"))

    def test_the_cve_of_the_top_stories_list_is_left_out_with_its_headline(self):
        r = self.check()
        why = self.left(r, "CVE-2026-118383")["why"]
        self.assertTrue(why.startswith("only in the page furniture"))
        self.assertIn("MongoDB", why)

    def test_what_is_negated_or_only_mentioned_is_left_out(self):
        r = self.check(adversary=[{"value": "Blackpoint Cyber", "kind": "group", "assertion": "referenced",
                                   "block": self.b("Blackpoint")}],
                       capability=[{"value": "CNCMachineRMS", "kind": "malware", "assertion": "negated",
                                    "block": self.b("delivery platform")}])
        self.assertEqual(self.left(r, "Blackpoint Cyber")["why"], "the article only mentions it")
        self.assertEqual(self.left(r, "CNCMachineRMS")["why"], "the article says it is not the case")

    def test_a_candidate_the_model_did_not_place_is_left_out_with_its_verdict(self):
        r = self.check(candidates=[{"candidate": self.n["veriffication-redirect.com"], "verdict": "benign",
                                    "why": "a legitimate site"}])
        self.assertEqual(self.left(r, "veriffication-redirect.com")["why"], "a legitimate site")
        self.assertEqual(self.left(r, "orders-amazon.com.advancedfences.com")["why"],
                         "the model did not place it in an activity")

    def test_relationships_between_objects_become_references(self):
        r = self.check(adversary=[{"value": "ROMULUS", "kind": "service", "block": self.b("delivery platform")}],
                       capability=[{"value": "CNCMachineRMS", "kind": "malware", "block": self.b("delivery platform")},
                                   {"value": "Legion Loader", "kind": "malware", "aliases": ["Satacom"],
                                    "block": self.b("Legion")}],
                       relationships=[{"source": "ROMULUS", "type": "delivers", "target": "CNCMachineRMS",
                                       "block": self.b("delivery platform")},
                                      {"source": "ROMULUS", "type": "delivers", "target": "Legion Loader",
                                       "block": self.b("Legion")},
                                      {"source": "ROMULUS", "type": "befriends", "target": "CNCMachineRMS",
                                       "block": self.b("delivery platform")}])
        self.assertEqual([(rel["type"], rel["reference"]) for rel in r["relationships"]],
                         [("delivers", True), ("delivers", False)])

    def test_a_cve_named_as_an_exploit_and_found_as_an_indicator_is_one_vulnerability_object(self):
        """The model called CVE-2026-76466 an exploit, and the draft had it as a
        malware object "in no galaxy" next to its vulnerability object."""
        blocks = ax.cut("# Hackers exploit Cisco Expressway\n\nAttackers exploit CVE-2026-76466 in Cisco "
                        "Expressway to reach internal networks.\n")
        ax.mark_furniture(blocks, "Hackers exploit Cisco Expressway")
        cands = ax.candidates(blocks)
        block = block_of(blocks, "Attackers")
        answer = self.answer(capability=[{"value": "CVE-2026-76466", "kind": "exploit", "block": block}],
                             infrastructure=[{"candidate": cands[0]["n"], "role": "exploited", "block": block}])
        r = ax.check(answer, blocks, cands, KNOWN)
        self.assertEqual([(i["map"]["as"], i["map"].get("template")) for i in r["items"]], [("object", "vulnerability")])
        self.assertEqual(r["items"][0]["map"]["fields"], [{"relation": "id", "value": "CVE-2026-76466"}])
        self.assertIn("the same in MISP as CVE-2026-76466", self.left(r, "CVE-2026-76466")["why"])

    def test_two_names_for_one_galaxy_cluster_are_one_tag_and_keep_their_relationships(self):
        r = self.check(adversary=[{"value": "ROMULUS", "kind": "service", "block": self.b("delivery platform")}],
                       capability=[{"value": "Legion Loader", "kind": "malware", "aliases": ["Satacom downloader"],
                                    "block": self.b("Legion")},
                                   {"value": "Satacom downloader", "kind": "malware", "block": self.b("Legion")}],
                       relationships=[{"source": "ROMULUS", "type": "delivers", "target": "Satacom downloader",
                                       "block": self.b("Legion")}])
        tags = [i["map"]["tag"] for i in r["items"] if i["map"]["as"] == "galaxy"]
        self.assertEqual(tags, ['misp-galaxy:malpedia="Satacom"'])
        self.assertIn("the same in MISP as Legion Loader", self.left(r, "Satacom downloader")["why"])
        self.assertEqual(r["relationships"][0]["target"], self.item(r, "Legion Loader")["id"])

    def test_an_activity_that_is_not_an_id_is_the_main_one(self):
        """The model answered a list where the activity goes, and the whole
        extraction stopped on it. An id is read as the activities have it."""
        r = self.check(capability=[{"value": "CNCMachineRMS", "kind": "malware", "activity": ["a2"],
                                    "block": self.b("delivery platform")},
                                   {"value": "Lumma Stealer", "kind": "malware", "activity": "A2",
                                    "block": self.b("Lumma")}])
        self.assertEqual([(i["value"], i["activity"]) for i in r["items"]],
                         [("CNCMachineRMS", "a1"), ("Lumma Stealer", "a2")])

    def test_unreadable_activities_fall_back_to_one_main_activity(self):
        r = ax.check({"title": "T", "activities": "none", "capability": [
            {"value": "CNCMachineRMS", "kind": "malware", "activity": "a9", "block": self.b("delivery platform")}]},
            self.blocks, self.cands, KNOWN)
        self.assertEqual(r["activities"], [{"id": "a1", "name": "T", "main": True}])
        self.assertEqual(r["items"][0]["activity"], "a1")

    def test_put_back_makes_the_cve_a_vulnerability_object_unticked(self):
        r = self.check()
        left = self.left(r, "CVE-2026-118383")["id"]
        item = ax.put_back(r, left, KNOWN)
        self.assertEqual(item["map"]["template"], "vulnerability")
        self.assertFalse(item["ticked"])
        self.assertFalse(item["to_ids"])
        self.assertNotIn("CVE-2026-118383", [entry["value"] for entry in r["left_out"]])
        self.assertIsNone(ax.put_back(r, "l999", KNOWN))

    def test_a_value_put_back_without_a_block_names_none(self):
        """Put back, a value the article never said had "block None" written
        after it in the Diamond Model report."""
        r = self.check(capability=[{"value": "Black Basta", "kind": "malware"}])
        item = ax.put_back(r, self.left(r, "Black Basta")["id"], KNOWN)
        item["ticked"] = True
        md = ax.diamond_markdown(r, self.blocks, {"title": "t", "label": "l", "date": ""})
        self.assertIn("- **Black Basta** (malware, reported)\n", md)
        self.assertNotIn("block None", md)

    def test_a_cluster_the_analyst_added_is_not_said_to_be_from_the_article(self):
        r = self.check()
        r["items"].append({"id": "i9", "vertex": "victim", "kind": "sector", "value": "Finance", "assertion": "reported",
                           "activity": r["activities"][0]["id"], "block": None, "ticked": True, "added": True})
        md = ax.diamond_markdown(r, self.blocks, {"title": "t", "label": "l", "date": ""})
        self.assertIn("### Victim\n- **Finance** (sector, added by the analyst)", md)

    def test_the_diamond_report_quotes_the_block_and_reads_as_text(self):
        r = self.check(capability=[{"value": "IconEdit2Turb.msi", "kind": "filename", "block": self.b("IconEdit2Turb")}])
        md = ax.diamond_markdown(r, self.blocks, {"title": "A *title*", "label": "The Hacker News", "date": "2026-11-20"})
        self.assertIn("A \\*title\\*", md)
        self.assertIn("> A malicious MSI installer", md)
        self.assertIn("### Victim\nThe article states none.", md)


if __name__ == "__main__":
    unittest.main()
