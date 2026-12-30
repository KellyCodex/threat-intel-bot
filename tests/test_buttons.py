"""The Slack buttons and the GitHub reader, against stand-ins that behave as the docs describe."""
import datetime as dt
import json
import unittest
from pathlib import Path
from unittest import mock

from tests.test_report import HEADER, LOG4J, Base
from threatbot import buttons, cli, engine, executive, github, slack, status

KEY = r"\d{8}-\d{6}"


class FakeSlack:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def record(**kw):
            self.calls.append((name, kw))
            return {"ok": True, "channel": {"id": "D1"}}
        return record

    def texts(self, name):
        return [kw.get("text") or kw.get("initial_comment", "") for n, kw in self.calls if n == name]


class FakeGitHub:
    """Answers like api.github.com. `mode` picks which path a repo takes."""

    def __init__(self, purls=(), mode="sbom"):
        self.purls, self.mode, self.polls, self.seen = purls, mode, 0, []

    def __call__(self, url, token="", accept=""):
        self.seen.append((url, token))
        path = url.replace(github.API, "")
        if path.startswith("/repos/acme/gone"):
            return 404, {}, b"{}"
        if path == "/repos/acme/web":
            return 200, {}, b'{"default_branch": "main"}'
        if path.endswith("generate-report"):
            if self.mode != "sbom":
                return 404, {}, b"{}"
            return 201, {}, json.dumps({"sbom_url": f"{github.API}/repos/acme/web/dependency-graph/sbom/fetch-report/1"}).encode()
        if "fetch-report" in path:
            self.polls += 1
            return (202, {}, b"") if self.polls == 1 else (302, {"Location": "https://files.example/sbom"}, b"")
        if url == "https://files.example/sbom":
            return 200, {}, json.dumps({"sbom": {"packages": [
                {"externalRefs": [{"referenceType": "purl", "referenceLocator": p}]} for p in self.purls]}}).encode()
        if "/git/trees/" in path:
            return 200, {}, json.dumps({"tree": [{"path": "app/composer.lock", "type": "blob"},
                                                 {"path": "vendor/x/composer.lock", "type": "blob"}]}).encode()
        if path.endswith("/contents/app/composer.lock"):
            return 200, {}, b'{"packages":[{"name":"x/y","version":"v1.2.0"},{"name":"x/z","version":"dev-main"}]}'
        raise AssertionError(url)


class GitHubReader(unittest.TestCase):
    def read(self, fake, repo="acme/web", token="secret"):
        with mock.patch.object(github, "get", fake), mock.patch.object(github.time, "sleep"):
            return github.packages(repo, token)

    def test_reads_the_package_list(self):
        fake = FakeGitHub(["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/%40scope/a@1.0.0",
                           "pkg:golang/github.com/x/y@v1.2.3", "pkg:composer/x/y@^2.0", "pkg:githubactions/a/b@4"])
        exact, loose = self.read(fake)
        self.assertEqual(exact, {("Maven", LOG4J, "2.14.1"), ("npm", "@scope/a", "1.0.0"), ("Go", "github.com/x/y", "1.2.3")})
        self.assertEqual(loose, {"x/y"})
        self.assertEqual(fake.polls, 2)

    def test_token_never_leaves_github(self):
        fake = FakeGitHub(["pkg:npm/a@1.0.0"])
        self.read(fake)
        self.assertIn(("https://files.example/sbom", ""), fake.seen)

    def test_falls_back_to_lock_files(self):
        exact, loose = self.read(FakeGitHub(mode="files"))
        self.assertEqual((exact, loose), ({("Packagist", "x/y", "1.2.0")}, {"x/z"}))

    def test_problems_are_explained(self):
        with self.assertRaisesRegex(github.ScanError, "not found"):
            self.read(FakeGitHub(), "acme/gone")
        with self.assertRaisesRegex(github.ScanError, "owner/name"):
            self.read(FakeGitHub(), "acme/web/../../user")


class Buttons(Base):
    PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"

    def setUp(self):
        super().setUp()
        self.web = FakeSlack()

    def post(self, repo="acme/web"):
        head = HEADER.strip() + ",repo,data\n"
        Path("s.csv").write_text(head + f"Acme,Shop,Apache,{LOG4J},2.14.1,Maven,yes,,{repo},Customer names\n"
                                        "Globex,VPN,Okta,Okta,1,,yes,,,\n")
        rows = engine.read_stack("s.csv")
        report = engine.run(rows)
        self.key = buttons.save_alert(report, rows)
        return report

    def body(self, user="U1", thread=None):
        return {"channel": {"id": "C1"}, "user": {"id": user}, "actions": [{"value": self.key}],
                "message": {"ts": "9.9", **({"thread_ts": thread} if thread else {})}}

    def scan(self, purls):
        with mock.patch.object(github, "get", FakeGitHub(purls)), mock.patch.object(github.time, "sleep"):
            buttons.on_scan(self.web, self.body(), "secret")

    def test_alert_has_both_buttons(self):
        report = self.post()
        with mock.patch.object(buttons, "call") as call:
            buttons.post_alert("xoxb-1", "C1", report, [])
        actions = call.call_args.kwargs["blocks"][-1]["elements"]
        self.assertEqual([a["action_id"] for a in actions], ["update_status", "scan_github", "ciso_summary"])
        self.assertRegex(actions[0]["value"], KEY)

    def test_scan_answers_in_the_thread(self):
        self.post()
        self.scan([self.PURL])
        posts = [kw for n, kw in self.web.calls if n == "chat_postMessage"]
        self.assertEqual({p["thread_ts"] for p in posts}, {"9.9"})
        text = json.dumps(posts[-1]["blocks"])
        for part in ("1 of 1 repo checked, 1 urgent", "Shop", "acme/web", LOG4J, "upgrade to 2.16.0 or later"):
            self.assertIn(part, text)
        self.assertNotIn("grey_question", text)

    def test_scan_says_when_the_repo_disagrees(self):
        self.post()
        with mock.patch.object(buttons.engine.matching, "match_packages", return_value=[]):
            self.scan(["pkg:maven/org.apache.logging.log4j/log4j-core@2.25.4"])
        text = json.dumps(self.web.calls[-1][1]["blocks"])
        self.assertIn("but its repo uses 2.25.4", text)

    def test_failed_scan_is_never_an_all_clear(self):
        self.post("acme/gone")
        self.scan([])
        text = json.dumps(self.web.calls[-1][1]["blocks"])
        self.assertIn("0 of 1 repo checked", text)
        self.assertIn("Couldn't scan `acme/gone`", text)
        self.assertNotIn("No known flaws", text)
        self.post()
        self.down = {"osv.dev"}
        self.scan([self.PURL])
        self.assertNotIn("No known flaws", json.dumps(self.web.calls[-1][1]["blocks"]))

    def test_summary_is_private_and_one_file_per_client(self):
        self.post()
        self.scan([self.PURL])
        self.web.calls.clear()
        buttons.on_summary(self.web, self.body(thread="1.1"))
        files = [kw for n, kw in self.web.calls if n == "files_upload_v2"]
        self.assertEqual({f["channel"] for f in files}, {"D1"})
        self.assertEqual([f["filename"] for f in files], ["acme.html", "globex.html"])
        self.assertNotIn("Globex", files[0]["content"])
        self.assertIn("and the GitHub scan", self.web.texts("chat_postMessage")[0])
        self.assertEqual(self.web.calls[-1][1]["thread_ts"], "1.1")
        self.assertNotIn("Shop", self.web.calls[-1][1]["text"])

    def test_summary_without_a_scan_says_so(self):
        self.post()
        buttons.on_summary(self.web, self.body())
        self.assertIn("Nobody has run the GitHub scan", self.web.texts("chat_postMessage")[0])

    def test_failed_summary_gives_the_reason_and_claims_nothing(self):
        self.post()

        class SlackError(Exception):
            response = {"error": "missing_scope"}
        self.web.files_upload_v2 = mock.Mock(side_effect=SlackError())
        buttons.on_summary(self.web, self.body())
        self.assertIn("missing_scope", self.web.texts("chat_postEphemeral")[0])
        self.assertNotIn("was sent", json.dumps(self.web.calls))

    def test_only_the_ciso_gets_the_summary(self):
        self.post()
        buttons.on_summary(self.web, self.body("U2"), ["U1"])
        self.assertEqual([n for n, _ in self.web.calls], ["chat_postEphemeral"])

    def test_old_or_odd_alert_ids_are_refused(self):
        self.key = "../../secrets"
        buttons.on_scan(self.web, self.body(), "")
        buttons.on_summary(self.web, self.body())
        self.assertEqual([n for n, _ in self.web.calls], ["chat_postEphemeral"] * 2)

    def test_a_system_counts_once_for_executives(self):
        report = self.post()
        self.scan([self.PURL, "pkg:maven/org.apache.logging.log4j/log4j-core@2.13.0"])
        both = engine.combine(report, buttons.read(self.key, "scan"))
        self.assertGreater(len(both["clients"][0]["items"]), 1)
        self.assertIn("One system we rely on", executive.build(both["clients"][0], [], both["date"])["lead"])


class Status(Base):
    MON = dt.date(2026, 1, 5)

    def setUp(self):
        super().setUp()
        self.web = FakeSlack()
        Path("s.csv").write_text(HEADER + f"Acme,Shop,Apache,{LOG4J},2.14.1,Maven,yes,\n")
        self.rows = engine.read_stack("s.csv")
        self.key = buttons.save_alert(self.run_on(self.MON), self.rows)

    def run_on(self, day):
        return engine.run(self.rows, today=day)

    def item(self, day):
        return self.run_on(day)["clients"][0]["items"][0]

    def body(self, kind="working", version="", until=None, link="", note="", user="U1"):
        def value(v, part="value"):
            return {"value": {part: v}}
        return {"user": {"id": user, "name": "sam.lastname"}, "view": {
            "id": "V", "hash": "h", "private_metadata": json.dumps({"key": self.key, "channel": "C1", "ts": "9.9"}),
            "state": {"values": {"systems": value([{"value": "0"}], "selected_options"), "link": value(link),
                                 "note": value(note), "until": value(until, "selected_date"), "version": value(version),
                                 "kind": {"status_kind": {"selected_option": {"value": kind}}}}}}}

    def submit(self, day=None, **answers):
        buttons.on_submit(self.web, self.body(**answers), today=day or self.MON)

    def test_claimed_work_goes_quiet_then_asks_again(self):
        self.submit(link="https://jira.example/X-1")
        self.assertIn("pick *Fixed*", self.web.texts("chat_postMessage")[-1])
        text = slack.message(self.run_on(dt.date(2026, 1, 6)))
        self.assertIn("1 in progress", text["text"])
        self.assertIn("<@U1> is on it since Jan 5, <https://jira.example/X-1|ticket>", json.dumps(text))
        self.assertNotIn("lastname", json.dumps(text) + status.FILE.read_text())  # Slack usernames can come from an email
        text = slack.message(self.run_on(dt.date(2026, 1, 8)))
        self.assertIn("1 needs an update", text["text"])
        self.assertIn("<@U1>, no update for 3 days", json.dumps(text))

    def test_new_cve_brings_it_back(self):
        self.submit()
        data = status.load()
        data["systems"][f"Acme|Shop|{LOG4J}"]["cves"] = []
        status.save(data)
        self.assertIn("new CVE", self.item(dt.date(2026, 1, 6))["status"]["again"])

    def test_dates_are_respected(self):
        for kind, phrase in (("working", "check-back date"), ("accepted", "expired")):
            self.submit(kind=kind, until="2026-01-20", note="Vendor visit")
            self.assertIsNone(self.item(dt.date(2026, 1, 19))["status"]["again"])
            self.assertIn(phrase, self.item(dt.date(2026, 1, 20))["status"]["again"])

    def test_fixed_is_checked_before_it_is_believed(self):
        safe = mock.patch.object(engine.matching, "match_packages", side_effect=lambda rows: [])
        self.submit(kind="fixed", version="2.15.0")  # the stand-in feed still flags it
        self.assertIn("still has", self.web.texts("chat_postMessage")[-1])
        self.assertEqual(status.load()["systems"][f"Acme|Shop|{LOG4J}"]["kind"], "working")
        with safe:
            self.submit(kind="fixed", version="2.25.4")
            self.assertIn("clears every serious CVE", self.web.texts("chat_postMessage")[-1])
            self.assertIn("1 fixed", self.web.texts("chat_update")[-1])
            result = self.run_on(dt.date(2026, 1, 6))
        self.assertEqual(result["clients"][0]["cleared"], ["Shop"])
        self.assertEqual(status.load()["systems"], {})
        self.assertEqual(status.with_versions(self.rows)[0]["version"], "2.25.4")
        self.assertEqual(status.with_versions([{**self.rows[0], "version": "2.26"}])[0]["version"], "2.26")

    def test_fix_is_not_accepted_when_feeds_are_down(self):
        self.down = {"osv.dev"}
        self.submit(kind="fixed", version="2.25.4")
        self.assertIn("stays open", self.web.texts("chat_postMessage")[-1])
        self.assertEqual(status.load(), {"systems": {}, "versions": {}})

    def test_failed_feed_keeps_statuses(self):
        self.submit()
        self.down = {"osv.dev"}
        self.run_on(dt.date(2026, 1, 6))
        self.assertTrue(status.load()["systems"])

    def test_form_checks(self):
        def errors(allowed=(), **kw):
            return buttons.form_errors(buttons.answers(self.body(**kw)["view"]), "U1", allowed, self.MON)
        self.assertEqual(errors(), {})
        self.assertIn("kind", errors(["U9"], kind="accepted", until="2026-01-20"))
        self.assertIn("until", errors(kind="accepted", until="2026-12-31"))
        self.assertIn("until", errors(until="2026-01-05"))
        self.assertIn("until", errors(until="2026-01-20"))
        self.assertEqual(errors(until="2026-01-19"), {})
        self.assertIn("version", errors(kind="fixed", version="latest"))
        self.assertIn("link", errors(link="https://x.example/a|b"))

    def test_form_follows_the_status(self):
        report = buttons.read(self.key, "alert")["report"]
        blocks = {k: [b["block_id"] for b in buttons.status_form(report, {}, k)["blocks"]] for k in status.KINDS}
        self.assertEqual(blocks["working"], ["systems", "kind", "link", "until", "note"])
        self.assertIn("version", blocks["fixed"])
        choices = buttons.status_form(report, {}, "working")["blocks"][1]["element"]["options"]
        fixed = next(c for c in choices if c["value"] == "fixed")
        self.assertIn("can't read your tickets", fixed["description"]["text"])
        self.assertLessEqual(len(fixed["description"]["text"]), 75)  # Slack's limit
        self.assertIn("until", blocks["accepted"])

    def test_brief_reflects_real_progress(self):
        self.submit()
        client = self.run_on(dt.date(2026, 1, 6))["clients"][0]
        self.assertIn("Work is under way on it", executive.build(client, [], "2026-01-06")["handling"])


class Connect(Base):
    def test_saves_only_checked_keys(self):
        answers = ["xoxb-1-a", "xapp-1-b", "C0AB", "", ""]
        with mock.patch("builtins.print"), mock.patch("builtins.input", side_effect=answers), \
                mock.patch.object(buttons, "call", side_effect=RuntimeError("invalid_auth")), \
                self.assertRaisesRegex(SystemExit, "doesn't recognize"):
            cli.main(["connect"])
        self.assertFalse(cli.SETTINGS.exists())
        with mock.patch("builtins.print"), mock.patch("builtins.input", side_effect=answers), \
                mock.patch.object(buttons, "call"):
            cli.main(["connect"])
        self.assertEqual(cli.setting("SLACK_CHANNEL"), "C0AB")


if __name__ == "__main__":
    unittest.main()
