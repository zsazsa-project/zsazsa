"""The Pipeline page's Overview and the activity filters: the outcomes per day
and by reason, what "Needs a look" lists and in what order, the counts beside
each filter choice, each counted under the other filters, a day of the chart
opening the activity on it, and a feed or a site of the scraper, each in a
tab of its own, opening Data collection on the events with its tag. Each tab
exports its list as CSV. Purging orphaned entries returns to the activity
and is in the audit log.

The database is temporary; MISP is not asked.

    python -m unittest tests.test_pipeline_overview
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bs4 import BeautifulSoup
from flask import Flask

import config
from core import db as core_db
from webapp import collection_cache, create_app, misp_store
from webapp.routes import pipeline


def _log(outcome, detail="", feed="Feed", ago="-0 days", n=1):
    with core_db.row_connection() as db:
        for _ in range(n):
            db.execute("INSERT INTO event_log (event_uuid, event_info, source_feed, outcome, detail, processed_at)"
                       " VALUES ('u', 'An event', ?, ?, ?, datetime('now', ?))", (feed, outcome, detail, ago))


class _TempLog(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.object(config, "DB_FILE", str(Path(tmp) / "test.db")))
        core_db.init_db()


class Overview(_TempLog):
    def setUp(self):
        super().setUp()
        _log("product_created", "vea; CVEs: CVE-2026-1", n=2)
        _log("not_relevant", "no PIR/GIR match", n=3)
        _log("not_relevant", "excluded by title filter")
        _log("http_error", "HTTP 403")
        _log("error", "No alert could be drafted", ago="-3 days")
        _log("not_relevant", "no PIR/GIR match", ago="-40 days")
        self.overview = pipeline._overview()

    def test_each_day_of_the_last_two_weeks_by_outcome(self):
        days = self.overview["days"]
        self.assertEqual(len(days), 14)
        self.assertEqual(days[-1]["date"], datetime.now(timezone.utc).date().isoformat())
        self.assertEqual({k: days[-1][k] for k in ("made", "declined", "problem", "total")},
                         {"made": 2, "declined": 4, "problem": 1, "total": 7})
        self.assertEqual(days[-4]["problem"], 1)
        self.assertEqual(sum(d["total"] for d in days), 8)

    def test_the_first_day_names_its_month(self):
        first = datetime.now(timezone.utc).date() - timedelta(days=13)
        self.assertEqual(self.overview["days"][0]["label"], f"{first.day} {first.strftime('%b')}")

    def test_the_last_30_days_by_the_reason_the_activity_gives(self):
        self.assertEqual((self.overview["made"], self.overview["declined"], self.overview["problem"]), (2, 4, 2))
        self.assertEqual([(r["label"], r["n"]) for r in self.overview["reasons"]["declined"]],
                         [("No requirement match", 3), ("Excluded by title", 1)])

    def test_a_reason_links_to_the_outcome_the_activity_filters_on(self):
        """A declined reason comes from the detail, which the filter cannot
        narrow to; the other outcomes each have their own entries."""
        self.assertEqual({r["outcome"] for r in self.overview["reasons"]["declined"]}, {""})
        self.assertEqual({r["label"]: r["outcome"] for r in self.overview["reasons"]["problem"]},
                         {"Article not fetched": "http_error", "Error": "error"})


class RunHistory(_TempLog):
    def test_older_runs_are_there_to_ask_for(self):
        """Only the newest twenty were shown, a few hours of an hourly schedule,
        and nothing led to the ones before."""
        for action in ("vea", "flash-intel", "daily-briefing"):
            core_db.log_pipeline_run_end(core_db.log_pipeline_run_start(action, "schedule"), "completed")
        runs, older = pipeline._run_history(2)
        self.assertEqual(([r["action"] for r in runs], older), (["daily-briefing", "flash-intel"], True))
        self.assertFalse(pipeline._run_history(3)[1])


class ProblemsOfTheWeek(_TempLog):
    def test_counted_as_the_activity_it_opens_filters_them(self):
        """Counted by calendar day, the entry could say more problems than the
        activity it opens showed."""
        _log("http_error", ago="-167 hours")
        _log("no_content", ago="-169 hours")
        _log("not_relevant", "no CVE found", ago="-1 hours")
        self.assertEqual(pipeline._pipeline_stats()["problems_7d"], 1)


class OneDay(_TempLog):
    """A day of the Overview's chart opens the activity on it, through the
    period filter."""

    def setUp(self):
        super().setUp()
        _log("product_created", ago="-2 days", n=2)
        _log("not_relevant", "no PIR/GIR match", ago="-2 days", feed="Other")
        _log("not_relevant", "no PIR/GIR match", ago="-3 days", n=4)
        _log("product_created")
        self.day = (datetime.now(timezone.utc) - timedelta(days=2)).date().isoformat()

    def total(self, **args):
        with mock.patch.object(pipeline, "scraper_enabled", return_value=False), \
             mock.patch.object(pipeline, "_cached_sources", return_value={}):
            return pipeline._activity_page(args, 0, 50)["total"]

    def test_only_that_day_is_shown(self):
        self.assertEqual(self.total(period=self.day), 3)

    def test_as_many_as_the_chart_counts_for_it(self):
        chart = next(d for d in pipeline._overview()["days"] if d["date"] == self.day)
        self.assertEqual(self.total(period=self.day), chart["total"])

    def test_a_day_runs_from_midnight_to_midnight(self):
        now = datetime.now(timezone.utc)
        before, after = ((now - timedelta(days=ago)).date().isoformat() for ago in (3, 1))
        with core_db.row_connection() as db:
            for stamp in (f"{before} 23:59:59", f"{self.day} 00:00:00", f"{self.day} 23:59:59", f"{after} 00:00:00"):
                db.execute("INSERT INTO event_log (event_uuid, event_info, source_feed, outcome, processed_at)"
                           " VALUES ('u', 'An event', 'Feed', 'not_relevant', ?)", (stamp,))
        self.assertEqual(self.total(period=self.day), 5)

    def test_it_goes_with_the_other_filters(self):
        self.assertEqual(self.total(period=self.day, outcome="product_created"), 2)
        self.assertEqual(self.total(period=self.day, source="Other"), 1)

    def test_a_period_that_is_no_date_filters_nothing(self):
        self.assertEqual(self.total(period="yesterday"), 8)

    def periods(self, **args):
        return pipeline._activity_facets(args)["period"]

    def test_the_period_filter_lists_the_day_chosen(self):
        choice = self.periods(period=self.day)[-1]
        self.assertEqual((choice["value"], choice["n"]), (self.day, 3))
        self.assertEqual(self.periods(period="2026-11-05")[-1]["label"], "Thursday 5 November 2026")

    def test_counted_under_the_other_filters(self):
        self.assertEqual(self.periods(period=self.day, source="Other")[-1]["n"], 1)

    def test_a_day_nothing_was_analysed_on_is_kept_at_0(self):
        empty = (datetime.now(timezone.utc) - timedelta(days=5)).date().isoformat()
        self.assertEqual(self.periods(period=empty)[-1]["n"], 0)

    def test_no_day_is_listed_unless_chosen(self):
        self.assertEqual([p["value"] for p in self.periods()], ["", "today", "48h", "7d", "30d"])
        self.assertEqual([p["value"] for p in self.periods(period="7d")], ["", "today", "48h", "7d", "30d"])


class PageLinks(_TempLog):
    def get(self, path, feeds=(), sites=(), sources=()):
        for patch in (
            mock.patch.object(config, "LOG_FILE", str(Path(config.DB_FILE).with_name("test.log")), create=True),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch.object(config, "IMAP_SOURCES", [], create=True),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch("webapp.routes.data_collection._sources", return_value=list(sources)),
            mock.patch.object(misp_store, "_test_connection", return_value={"ok": True}),
            mock.patch.object(misp_store, "test_scraper_misp", return_value={"ok": True}),
            mock.patch.object(misp_store, "test_webapp_misp", return_value={"ok": True}),
            mock.patch.object(misp_store, "scraper_tag_counts", return_value=(list(feeds), list(sites))),
            mock.patch.object(config, "MISP_SCRAPER_SINCE_DAYS", 30, create=True),
        ):
            self.enterContext(patch)
        self.record = self.enterContext(mock.patch("webapp.audit.record"))
        return create_app().test_client().get(path)

    def page(self, feeds=(), sites=(), sources=()):
        response = self.get("/pipeline", feeds, sites, sources)
        self.assertEqual(response.status_code, 200)
        return BeautifulSoup(response.data, "html.parser")

    def csv(self, kind, feeds=(), sites=()):
        return self.get(f"/pipeline/scraper-{kind}.csv", feeds, sites)

    def test_each_day_and_its_date_open_the_activity_on_it(self):
        _log("product_created")
        page = self.page()
        dates = [d["date"] for d in pipeline._overview()["days"]]
        for selector in ("a.day-chart-col", ".day-chart-labels a"):
            links = page.select(selector)
            self.assertEqual([a["data-period"] for a in links], dates)
            self.assertEqual({a["data-pipeline-tab"] for a in links}, {"activity"})

    def test_each_feed_opens_data_collection_on_its_tag(self):
        """Counted from the tag, so filtered on it, and the link says why the
        list there can be shorter than the count here."""
        tag = "scraper:data-collection-source:Security.NL"
        page = self.page([{"source_feed": "Security.NL", "tag": tag, "n": 274}])
        link = page.select_one(".pipeline-feed a.name")
        self.assertEqual(link.get_text(), "Security.NL")
        self.assertEqual(link["href"], "/collection/?tag=scraper:data-collection-source:Security.NL")
        self.assertIn("every event the scraper MISP has from it", link["title"])
        self.assertIn("only those of the last 30 days", link["title"])
        self.assertIn("hides the ones already set aside", link["title"])

    def test_each_site_opens_data_collection_on_its_tag(self):
        tag = "scraper:primary-data-collection-source:therecord.media"
        page = self.page(sites=[{"site": "therecord.media", "tag": tag, "n": 12}])
        link = page.select_one("#site-counts .pipeline-feed a.name")
        self.assertEqual(link.get_text(), "therecord.media")
        self.assertEqual(link["href"], "/collection/?tag=scraper:primary-data-collection-source:therecord.media")
        self.assertIn("events of therecord.media", link["title"])
        self.assertEqual(page.select_one("#site-counts .num").get_text(), "12")

    def test_feeds_and_sites_are_tabs_side_by_side(self):
        """The feeds open first; a tab without rows says so rather than
        vanishing, and the sites tab says what puts the tag there."""
        feed = {"source_feed": "Security.NL", "tag": "scraper:data-collection-source:Security.NL", "n": 3}
        page = self.page([feed])
        tabs = page.select(".scraper-count-tabs button")
        self.assertEqual([t.get_text(strip=True) for t in tabs], ["Events per feed", "Events per site"])
        self.assertIn("active", page.select_one("#feed-counts")["class"])
        self.assertNotIn("active", page.select_one("#site-counts")["class"])
        self.assertIn("add_source_website_as_tag", page.select_one("#site-counts").get_text())

    def test_the_tabs_are_on_the_scraper_card_with_sites_alone(self):
        site = {"site": "security.nl", "tag": "scraper:primary-data-collection-source:security.nl", "n": 4}
        page = self.page(sites=[site], sources=[{"id": "scraper", "kind": "scraper", "label": "Scraper"}])
        tabs = page.select(".scraper-count-tabs")
        self.assertEqual(len(tabs), 1)
        self.assertIn("Newest event", tabs[0].find_parent(class_="card").get_text())
        self.assertIn("No event has a feed tag", page.select_one("#feed-counts").get_text())
        self.assertEqual(page.select_one("#site-counts a.name").get_text(), "security.nl")

    def test_no_feed_or_site_leaves_the_tabs_out(self):
        self.assertIsNone(self.page().select_one(".scraper-count-tabs"))

    def test_each_tab_shows_eight_and_has_its_own_show_all(self):
        feeds = [{"source_feed": f"F{i}", "tag": f"scraper:data-collection-source:F{i}", "n": 20 - i} for i in range(9)]
        sites = [{"site": f"s{i}.example", "tag": f"scraper:primary-data-collection-source:s{i}.example", "n": 20 - i}
                 for i in range(10)]
        page = self.page(feeds, sites)
        for pane, total, noun in (("#feed-counts", 9, "feeds"), ("#site-counts", 10, "sites")):
            self.assertEqual(len(page.select(f"{pane} .pipeline-feed.count-extra.d-none")), total - 8)
            button = page.select_one(f"{pane} .toggle-counts")
            self.assertEqual(button.get_text(" ", strip=True), f"Show all {total} {noun}")

    def test_each_tab_links_its_own_csv(self):
        feed = {"source_feed": "Security.NL", "tag": "scraper:data-collection-source:Security.NL", "n": 3}
        site = {"site": "security.nl", "tag": "scraper:primary-data-collection-source:security.nl", "n": 4}
        page = self.page([feed], [site])
        self.assertEqual(page.select_one("#feed-counts a.scraper-counts-csv")["href"], "/pipeline/scraper-feeds.csv")
        self.assertEqual(page.select_one("#site-counts a.scraper-counts-csv")["href"], "/pipeline/scraper-sites.csv")

    def test_the_feeds_csv(self):
        response = self.csv("feeds", feeds=[
            {"source_feed": "Security.NL", "tag": "scraper:data-collection-source:Security.NL", "n": 274},
            {"source_feed": "=HYPERLINK()", "tag": "scraper:data-collection-source:=HYPERLINK()", "n": 1}])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertRegex(response.headers["Content-Disposition"], r'attachment; filename="scraper-feeds-\d{8}\.csv"')
        self.assertEqual(response.get_data(as_text=True).splitlines(), [
            "feed,tag,events",
            "Security.NL,scraper:data-collection-source:Security.NL,274",
            "'=HYPERLINK(),scraper:data-collection-source:=HYPERLINK(),1"])
        self.record.assert_called_once()
        self.assertEqual(self.record.call_args.args, ("export", "scraper-counts"))

    def test_the_sites_csv(self):
        response = self.csv("sites", sites=[
            {"site": "therecord.media", "tag": "scraper:primary-data-collection-source:therecord.media", "n": 9}])
        self.assertEqual(response.get_data(as_text=True).splitlines(), [
            "site,tag,events", "therecord.media,scraper:primary-data-collection-source:therecord.media,9"])

    def test_an_empty_list_gives_the_header_only(self):
        self.assertEqual(self.csv("sites").get_data(as_text=True).splitlines(), ["site,tag,events"])

    def test_any_other_list_is_not_found(self):
        self.assertEqual(self.csv("mailboxes").status_code, 404)


class Attention(unittest.TestCase):
    OK = {"ok": True, "configured": True}

    def source(self, label, **state):
        row = {"label": label, "kind": "misp", "ok": True, "error": "", "manual": False, "refresh_error": "",
               "refresh_overdue": False, "refresh_age": "4m ago", "limit_reached": False}
        return {**row, **state}

    def logged_run(self, action, minutes_ago, status, **extra):
        # As the run log stores it.
        started = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S")
        return {"action": action, "label": pipeline._RUN_ACTIONS.get(action, action),
                "started_at": started, "status": status, "result": None, **extra}

    def attention(self, sources=(), mailboxes=(), runs=(), servers=(), problems=0, scraper=None):
        return pipeline._attention(scraper or self.OK, self.OK, list(sources), list(mailboxes), list(runs),
                                   {"servers": list(servers)}, problems)

    def test_nothing_down_lists_nothing(self):
        self.assertEqual(self.attention(sources=[self.source("CIRCL")]), [])

    def test_what_is_down_comes_first(self):
        found = self.attention(
            sources=[self.source("Partner", limit_reached=True),
                     self.source("CIRCL", ok=False, error="Connection timed out")],
            mailboxes=[{"name": "vendor-alerts", "enabled": True, "status": "failed", "message": "LOGIN failed"}],
            servers=[{"label": "CIRCL", "error": "403"}], problems=3)
        self.assertEqual([(i["level"], i["title"]) for i in found], [
            ("danger", "CIRCL is unreachable"),
            ("danger", "Mailbox vendor-alerts failed its last poll"),
            ("warning", "3 problems in the last 7 days"),
            ("info", "Partner filled its limit on the last refresh"),
            ("info", "The indicator counts of CIRCL could not be read"),
        ])

    def test_the_problems_open_the_activity_filtered_to_them(self):
        [item] = self.attention(problems=1)
        self.assertEqual((item["tab"], item["outcome"], item["period"]), ("activity", "problems", "7d"))

    def test_a_failed_run_until_a_later_run_of_its_action(self):
        runs = [self.logged_run("analyser", 10, "completed"), self.logged_run("analyser", 70, "failed"),
                self.logged_run("flash-intel", 30, "failed", result={"message": "429 rate limit"}),
                self.logged_run("vea", 50, "running", interrupted=True)]
        found = self.attention(runs=runs)
        self.assertEqual([i["title"].split(" at ")[0] for i in found], ["Flash intel alert failed", "Vulnerability advisory was interrupted"])
        self.assertEqual(found[0]["text"], "429 rate limit")
        self.assertEqual(found[0]["title"], f"Flash intel alert failed at {runs[2]['started_at'][:16].replace('T', ' ')}")

    def test_a_failure_older_than_a_week_is_left_out(self):
        self.assertEqual(self.attention(runs=[self.logged_run("vea", 8 * 24 * 60, "failed")]), [])

    def test_the_scraper_is_listed_once(self):
        down = {"ok": False, "configured": True, "error": "refused"}
        found = self.attention(scraper=down, sources=[self.source("MISP scraper", kind="scraper", ok=False, error="refused")])
        self.assertEqual([i["title"] for i in found], ["MISP scraper is unreachable"])
        self.assertEqual([i["title"] for i in self.attention(scraper=down)], ["The scraper MISP is unreachable"])

    def test_a_manual_source_is_never_down(self):
        self.assertEqual(self.attention(sources=[self.source("Manual", manual=True, ok=True)]), [])


class Facets(_TempLog):
    def setUp(self):
        super().setUp()
        _log("product_created", feed="A", n=2)
        _log("http_error", feed="A", ago="-10 days")
        _log("not_relevant", "no CVE found", feed="B")

    def counts(self, facet, **args):
        return {c["label"]: c["n"] for c in pipeline._activity_facets(args)[facet]}

    def test_the_outcomes_are_counted_under_the_other_filters(self):
        self.assertEqual(self.counts("outcome", source="A"),
                         {"All outcomes": 3, "Product made": 2, "Any problem": 1, "Article not fetched": 1})

    def test_the_feeds_are_counted_whatever_feed_is_chosen(self):
        self.assertEqual(self.counts("source", source="A"), {"All feeds": 4, "A": 3, "B": 1})

    def test_the_periods(self):
        self.assertEqual(self.counts("period", source="A"),
                         {"Any time": 3, "Today": 2, "Last 48 hours": 2, "Last 7 days": 2, "Last 30 days": 3})

    def test_the_choice_made_is_kept_when_nothing_has_it(self):
        self.assertEqual(self.counts("outcome", source="A", outcome="not_relevant")["Declined"], 0)
        self.assertEqual(self.counts("source", source="C", period="today")["C"], 0)

    def test_any_problem_is_a_choice_of_its_own(self):
        choices = pipeline._activity_facets({"problems": "1"})["outcome"]
        self.assertEqual([(c["value"], c.get("sub", False)) for c in choices if c["value"] in ("problems", "http_error")],
                         [("problems", False), ("http_error", True)])

    def test_the_first_page_has_them_and_the_next_not(self):
        app = Flask(__name__)
        app.register_blueprint(pipeline.bp)
        with mock.patch.object(pipeline, "scraper_enabled", return_value=False):
            first = app.test_client().get("/pipeline/activity").get_json()
            more = app.test_client().get("/pipeline/activity?offset=50").get_json()
        self.assertIn("facets", first)
        self.assertNotIn("facets", more)


class PurgeReturnsToTheActivity(unittest.TestCase):
    def test_the_redirect_opens_the_activity_tab(self):
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(pipeline.bp)
        with mock.patch.object(pipeline, "scraper_enabled", return_value=False):
            reply = app.test_client().post("/pipeline/purge-orphaned")
        self.assertEqual(reply.status_code, 302)
        self.assertTrue(reply.headers["Location"].endswith("/pipeline#activity"))

    def test_what_is_purged_is_in_the_audit_log(self):
        app = Flask(__name__)
        app.secret_key = "test"
        app.register_blueprint(pipeline.bp)
        for purged, entries in (((2, 5), 1), ((0, 5), 0)):
            with self.subTest(purged=purged), \
                 mock.patch.object(pipeline, "scraper_enabled", return_value=True), \
                 mock.patch.object(pipeline, "_purge_orphaned_rows", return_value=purged), \
                 mock.patch.object(pipeline.audit, "record") as record:
                app.test_client().post("/pipeline/purge-orphaned")
            self.assertEqual(record.call_count, entries)
            if entries:
                self.assertEqual(record.call_args.args, ("delete", "event-log"))
                self.assertIn("purged 2 orphaned entries of 5", record.call_args.kwargs["details"])


if __name__ == "__main__":
    unittest.main()
