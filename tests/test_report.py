"""The whole run, with stand-in feeds shaped like the real ones."""
import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from threatbot import ai, cli, engine, executive, feeds, impact, matching, report, safety, slack

LOG4J = "org.apache.logging.log4j:log4j-core"
HEADER = "client,asset,vendor,product,version,ecosystem,internet_facing,managed\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.old, self.dir = os.getcwd(), tempfile.TemporaryDirectory()
        os.chdir(self.dir.name)
        self.down, self.sent = set(), []
        patch = mock.patch.object(feeds, "http_json", self.fake)
        patch.start()
        self.recent = {}
        recent = mock.patch.object(feeds, "get_new_cves", lambda: (self.recent, "2026-01-01", []))
        recent.start()
        records = mock.patch.object(feeds, "get_cve", return_value={})
        records.start()
        self.addCleanup(records.stop)
        self.addCleanup(recent.stop)
        self.addCleanup(self.dir.cleanup)
        self.addCleanup(os.chdir, self.old)
        self.addCleanup(patch.stop)

    def fake(self, url, body=None, headers=None, tries=3):
        if any(d in url for d in self.down):
            raise OSError("down")
        if "known_exploited" in url:
            return {"catalogVersion": "x", "count": 1, "vulnerabilities": [
                {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
                 "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
                 "forensicTriage": "Yes", "knownRansomwareCampaignUse": "Known",
                 "notes": "https://nvd.nist.gov/x ; https://logging.apache.org/security ; "}]}
        if url.endswith("querybatch"):
            if body["queries"][0].get("page_token"):
                return {"results": [{"vulns": [{"id": "GHSA-two"}]}]}
            return {"results": [{"vulns": [{"id": "GHSA-one"}], "next_page_token": "p2"}]}
        if "/vulns/" in url:
            one = url.endswith("one")
            return {"id": url[-8:], "aliases": ["CVE-2021-44228" if one else "CVE-2021-45046"],
                    "summary": "Remote <script> injection", "database_specific": {"severity": "CRITICAL"},
                    "affected": [{"package": {"name": LOG4J}, "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "2.13.0"}, {"fixed": "2.15.0" if one else "2.16.0"}]}]}]}
        if "epss" in url:
            return {"data": [{"cve": "CVE-2021-44228", "epss": "0.94"}]}
        if "anthropic" in url:
            return {"content": [{"type": "text", "text": self.ai}]}
        if "slack" in url:
            self.sent.append(body)
            return "ok"
        raise AssertionError(url)

    def run_rows(self, text=f"A & B,App,Apache,{LOG4J},2.14.1,Maven,yes,\n", **options):
        Path("s.csv").write_text(HEADER + text, encoding="utf-8")
        return engine.run(engine.read_stack("s.csv"), **options)


class Report(Base):
    def test_one_item_covers_every_cve(self):
        item = self.run_rows()["clients"][0]["items"][0]
        self.assertEqual([f["cve"] for f in item["cves"]], ["CVE-2021-44228", "CVE-2021-45046"])
        self.assertEqual((item["priority"], item["action"]), ("P1", "Upgrade to 2.16.0 or later"))
        self.assertEqual(item["triage"], "required")
        self.assertEqual(item["cves"][0]["advisory"], "https://logging.apache.org/security")

    def test_new_means_first_seen_today(self):
        first = lambda r: r["clients"][0]["items"][0]
        self.assertEqual(first(self.run_rows(today=dt.date(2026, 1, 5)))["new"], 0)
        state = json.loads(engine.STATE.read_text())
        del state["seen"]["A & B|App|CVE-2021-45046"]
        engine.STATE.write_text(json.dumps(state))
        for _ in range(2):  # running again on the same day keeps the mark
            self.assertEqual(first(self.run_rows(today=dt.date(2026, 1, 6)))["new"], 1)
        self.assertEqual(first(self.run_rows(today=dt.date(2026, 1, 7)))["new"], 0)

    def test_cleared_needs_a_working_check(self):
        flagged = f"A,App,Apache,{LOG4J},2.14.1,Maven,yes,\n"
        gone = "A,Other,Okta,Okta,1,,,\n"
        self.run_rows(flagged, today=dt.date(2026, 1, 5))
        self.down = {"osv.dev"}
        for day in (6, 7):
            result = self.run_rows(flagged, today=dt.date(2026, 1, day))
            self.assertEqual(result["clients"][0]["cleared"], [])
        self.down = set()
        for _ in range(2):  # running the report, then Slack, gives the same answer
            result = self.run_rows(gone, today=dt.date(2026, 1, 8))
            self.assertEqual(result["clients"][0]["cleared"], ["App"])
        self.assertIn("1 no longer flagged", slack.message(result)["text"])
        self.assertEqual(self.run_rows(gone, today=dt.date(2026, 1, 9))["clients"][0]["cleared"], [])

    def test_failed_feed_is_never_an_all_clear(self):
        for host in ("osv.dev", "known_exploited", "epss"):
            self.down = {"known_exploited", "cisagov"} if host == "known_exploited" else {host}
            result = self.run_rows()
            self.assertTrue(result["gaps"], host)
            self.assertIn("Incomplete", report.html(result))
            self.assertIn("Incomplete", report.markdown(result))
            self.assertIn("incomplete", json.dumps(slack.message(result)))

    def test_feed_text_is_escaped(self):
        page = report.html(self.run_rows())
        self.assertNotIn("Remote <script>", page)
        self.assertIn("Remote &lt;script&gt;", page)
        self.assertIn("A &amp; B", page)

    def test_managed_services_are_named_not_checked(self):
        result = self.run_rows("A,Okta,Okta,Okta,,,yes,yes\n")
        self.assertEqual(result["checked"], 0)
        self.assertIn("Not checked, patched by the vendor: Okta", report.markdown(result))

    def test_ai_cannot_add_a_cve(self):
        result = self.run_rows()
        self.ai = "Patch CVE-2021-44228 today."
        self.assertEqual(ai.opening(result, "key"), self.ai)
        self.ai = "Also worry about CVE-2099-12345."
        with self.assertRaises(ValueError):
            ai.opening(result, "key")

    def test_stack_errors_name_the_row(self):
        with self.assertRaisesRegex(engine.StackError, "row 2"):
            self.run_rows("A,App,,x,1,,,\n")


class Executive(Base):
    def test_covers_one_client_in_plain_words(self):
        result = self.run_rows(f"Acme,Web app,Apache,{LOG4J},2.14.1,Maven,yes,\n"
                               f"Globex,Other,Apache,{LOG4J},2.14.1,Maven,yes,\n")
        page = executive.html(result["clients"][0], result)
        for shown in ("Web app", "our reputation are at risk", "One system we rely on", "Not recorded", "class=on aria-current=true>High"):
            self.assertIn(shown, page)
        for hidden in ("Globex", "CVE-", "2.14.1", "log4j"):
            self.assertNotIn(hidden, page)

    def test_incomplete_check_is_not_reported_as_quiet(self):
        self.down = {"osv.dev"}
        result = self.run_rows()
        page = executive.html(result["clients"][0], result)
        self.assertIn("the check was incomplete", page)
        self.assertIn("Not rated", page)
        self.assertNotIn(">Low<", page)

    def test_team_notes_use_only_what_the_stack_file_says(self):
        def notes(**row):
            items = [{"asset": "Portal", "owner": "", "data": "", "if_down": "", "used_for": "", **row}]
            return {**dict(impact.by_team(items, "2027-01-04")), "Fines": impact.fines(items, "2027-01-04")}
        blank = notes()
        self.assertIn("We don't have a record of what information is on Portal", str(blank["Legal"]))
        self.assertIn("record of whether customers depend on Portal", str(blank["Sales and Customer Success"]))
        for guess in ("HIPAA", "PCI", "GDPR"):
            self.assertNotIn(guess, str(blank))
        self.assertNotIn("HIPAA", str(notes(data="No patient data")))
        full = notes(data="Patient records and staff payroll", if_down="Booking stops")
        self.assertEqual(list(full), ["Corporate and Brand", "Legal", "Finance", "Operations",
                                      "Sales and Customer Success", "HR", "Fines"])
        self.assertIn("HIPAA", str(full["Fines"]))
        self.assertIn("Customers could be affected", str(full["Sales and Customer Success"]))
        self.assertIn("DFARS", str(notes(data="Controlled defense information")["Fines"]))
        quiet = notes(data="Source code", if_down="Releases stop")
        self.assertIn("No customer impact is recorded", str(quiet["Sales and Customer Success"]))

    def test_it_briefs_and_never_asks(self):
        result = self.run_rows()
        page = executive.html(result["clients"][0], result)
        for line in ("have not determined if this is a breach condition yet", "isolate the possible attacker",
                     "incident recovery plan", "conference bridge", "business continuity plan", "Corporate and Brand"):
            self.assertIn(line, page)
        for ask in ("Please", "Decide", "Tell us", "Pick a time", "Check with"):
            self.assertNotIn(ask, page)

    def test_california_amounts_change_with_the_year(self):
        item = [{"asset": "Portal", "data": "Customer names", "if_down": "", "used_for": ""}]
        self.assertIn("$107 to $799", str(impact.fines(item, "2026-12-31")))
        self.assertIn("$114 to $855 per person", str(impact.fines(item, "2027-01-01")))
        self.assertIn("$1.1 million to $8.6 million", str(impact.fines(item, "2027-01-04")))

    def test_headline_leads_with_the_business(self):
        def risk(**row):
            return impact.at_risk([{"asset": "X", "data": "", "if_down": "", "used_for": "", **row}])
        self.assertEqual(risk(), "business operations and our reputation")
        self.assertEqual(risk(data="Controlled defense information", if_down="Customers lose power"),
                         "customer service, defense information and our reputation")

    def test_clients_with_similar_names_get_their_own_file(self):
        used = set()
        self.assertEqual([executive.filename(n, used) for n in ("A&B", "a b")], ["a-b.html", "a-b-2.html"])


class Safety(Base):
    def test_paused_bot_refuses_to_run(self):
        safety.STOP.write_text("")
        with self.assertRaisesRegex(SystemExit, "paused"):
            cli.main(["run"])

    def test_keys_are_private_and_pages_cannot_phone_home(self):
        cli.save_setting("X", "1")
        if cli.os.name != "nt":
            self.assertEqual(cli.SETTINGS.stat().st_mode & 0o077, 0)
        result = self.run_rows()
        for page in (report.html(result), executive.html(result["clients"][0], result)):
            self.assertIn("default-src 'none'", page)

    def test_a_request_with_keys_never_follows_a_redirect(self):
        self.assertIsNone(safety.NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example"))


class Slack(Base):
    def test_deadline_shows_how_late_it_is(self):
        def line(day):
            return slack.urgency(self.run_rows(today=day)["clients"][0]["items"][0], day.isoformat())
        with mock.patch.object(feeds, "get_cve", return_value={}):
            self.assertIn("deadline Dec 24 (3 days left)", line(dt.date(2021, 12, 21)))
            self.assertIn("deadline Dec 24 (today)", line(dt.date(2021, 12, 24)))
            late = line(dt.date(2021, 12, 25))
        for part in ("CISA: being exploited* (listed Dec 10)", "(1 day past)", "used in ransomware", "forensic check required"):
            self.assertIn(part, late)

    def test_listing_and_deadline_come_from_the_same_cve(self):
        def f(listed, due):
            return {"cisa_attacks": None, "listed_on": listed, "cisa_due": due, "cisa_triage": False, "exploited": True,
                    "ransomware": False, "easy": False, "cvss": 9}
        facts = engine.cisa_facts([f("2025-12-17", "2025-12-24"), f("2026-12-28", "2026-12-31"), f(None, None)])
        line = slack.urgency({"cisa": facts}, "2026-12-29")
        self.assertIn("(listed Dec 28) | *deadline Dec 31 (2 days left)*, plus 1 older missed deadline", line)

    def test_message_fits_slack_limits(self):
        result = self.run_rows()
        client = result["clients"][0]
        for i in client["items"]:
            i["asset"] = "x" * 700
        client["items"] = client["items"] * 30
        result["clients"] = [client] * 60
        m = slack.message(result)
        self.assertLessEqual(len(m["blocks"]), 50)
        for b in m["blocks"]:
            self.assertLessEqual(len(b.get("text", {}).get("text", "")), 3000)
        self.assertIn("more urgent items", json.dumps(m))

    def test_failed_check_shows_in_the_title(self):
        self.down = {"osv.dev"}
        self.assertIn("check incomplete", slack.message(self.run_rows())["text"])

    def test_message_carries_what_a_responder_needs(self):
        text = json.dumps(slack.message(self.run_rows()))
        for part in ("upgrade to 2.16.0 or later", "No owner", "check for a break-in first", "CVE-2021-44228", "+1"):
            self.assertIn(part, text)

    def test_setup_saves_only_a_working_url(self):
        good = "https://hooks.slack.com/services/T1/B2/c3"
        with mock.patch("builtins.print"):
            with mock.patch("builtins.input", return_value="https://api.slack.com/apps"), self.assertRaises(SystemExit):
                cli.main(["setup"])
            self.assertFalse(cli.SETTINGS.exists())
            with mock.patch("builtins.input", return_value=good):
                cli.main(["setup"])
            Path("s.csv").write_text(HEADER + f"A,App,Apache,{LOG4J},2.14.1,Maven,yes,\n")
            cli.main(["run", "s.csv", "--slack"])
        self.assertEqual(cli.setting("SLACK_WEBHOOK_URL"), good)
        self.assertEqual(len(self.sent), 2)  # test message, then the alert
        self.assertTrue(Path("output/report.html").exists())


class NewCves(Base):
    ROW = "Acme,Gateway,Citrix,NetScaler ADC,13.1-60.1,,yes,\n"

    def record(self, product="NetScaler ADC", score=9.3, ssvc=None):
        other = [{"metrics": [{"other": {"type": "ssvc", "content": {"options": ssvc}}}]}] if ssvc else []
        return {"cveMetadata": {"datePublished": "2026-12-10T00:00:00Z"}, "containers": {"adp": other, "cna": {
            "title": "Memory overflow", "metrics": [{"cvssV4_0": {"baseScore": score}}],
            "affected": [{"vendor": "Citrix", "product": product, "defaultStatus": "unaffected", "versions": [
                {"status": "affected", "version": "0", "lessThan": "13.1-64.43", "versionType": "patch"}]}]}}}

    def check(self, record, row=ROW, product="NetScaler ADC"):
        self.recent = {"CVE-2026-141111": ["2026-12-10", [["Citrix", product]]]}
        with mock.patch.object(feeds, "get_cve", return_value=record):
            return self.run_rows(row, today=dt.date(2026, 12, 12))

    def test_critical_flaw_is_raised_before_it_is_exploited(self):
        result = self.check(self.record())
        item = result["clients"][0]["items"][0]
        self.assertEqual((item["priority"], item["action"]), ("P2", "Upgrade to 13.1-64.43 or later"))
        text = json.dumps(slack.message(result))
        for part in ("NEW CVE", "CVE-2026-141111", "critical, published Dec 10", "Not rated by CISA yet", "CVSS 9.3"):
            self.assertIn(part, text)

    def test_cisa_signals_raise_it_further(self):
        easy = [{"Exploitation": "none"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]
        self.assertEqual(self.check(self.record(score=7.5))["clients"][0]["items"][0]["priority"], "P3")
        self.assertEqual(self.check(self.record(score=7.5, ssvc=easy))["clients"][0]["items"][0]["priority"], "P2")
        active = self.check(self.record(score=7.5, ssvc=[{"Exploitation": "active"}]))
        self.assertEqual(active["clients"][0]["items"][0]["priority"], "P1")
        self.assertIn("CISA: being exploited", json.dumps(slack.message(active)))
        text = json.dumps(slack.message(self.check(self.record(ssvc=[{"Exploitation": "poc"}]))))
        self.assertIn("no attacks seen yet*, but attack code is public", text)

    def test_sister_products_are_not_mixed_up(self):
        row = "client,asset,vendor,product,version,aliases\nA,G,Citrix,NetScaler ADC,13.1-60.1,NetScaler;ADC\n"
        Path("a.csv").write_text(row)
        r = engine.read_stack("a.csv")[0]
        for name, same in (("NetScaler Console", False), ("NetScaler", True), ("ADC", True), ("Citrix Gateway, Citrix ADC", True),
                           ("NetScaler ADC and NetScaler Gateway", True), ("NetScaler Gateway", False)):
            self.assertEqual(matching.same_product(r, name), same, name)

    def test_old_unclear_cves_are_set_aside_but_listed(self):
        def f(cve, status, published, has_fix=False):
            return {"client": "A", "asset": "FW", "product": "OS", "cve": cve, "status": status, "published": published,
                    "has_fix": has_fix}
        found = [f("CVE-2018-1", "confirm", "2018-06-01"), f("CVE-2025-1", "confirm", "2025-06-01")]
        engine.set_aside_old(found)
        self.assertEqual([x["status"] for x in found], ["confirm"] * 2)  # nothing dates the version yet
        engine.set_aside_old(found + [f("CVE-2025-2", "not affected", "2025-12-01", True)])
        self.assertEqual([x["status"] for x in found], [engine.OLD, "confirm"])

    def test_lost_feed_is_reported(self):
        with mock.patch.object(feeds, "get_new_cves", side_effect=OSError("down")):
            self.assertIn("list of new CVEs", " ".join(self.run_rows(self.ROW)["gaps"]))


class OtherSources(Base):
    def test_record_that_contradicts_itself(self):  # shape of CVE-2025-3935
        record = {"containers": {"cna": {
            "affected": [{"product": "ScreenConnect", "defaultStatus": "unaffected",
                          "versions": [{"status": "affected", "version": "<25.2.3"}]}],
            "descriptions": [{"value": "ScreenConnect versions 25.2.3 and earlier versions may be susceptible."}]}}}
        def check(version):
            return matching.check_record({"product": "ScreenConnect", "aliases": "", "version": version}, record)[:2]
        self.assertEqual(check("23.9.7"), ("affected", "after 25.2.3"))
        self.assertEqual(check("25.2.3")[0], "confirm")
        self.assertEqual(check("25.2.4")[0], "not affected")

    def test_local_advisories_ignore_letter_case(self):
        folder = Path("db/advisories/github-reviewed/x")
        folder.mkdir(parents=True)
        (folder / "a.json").write_text(json.dumps({
            "id": "GHSA-x", "aliases": ["CVE-2025-1"], "summary": "Bad", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "NuGet", "name": "Microsoft.NetCore.App"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "8.0.0"}, {"fixed": "8.0.21"}]}]}]}))
        result = self.run_rows("A,.NET,Microsoft,Microsoft.NETCore.App,8.0.20,NuGet,,\n", advisories="db")
        self.assertEqual([f["cve"] for f in result["findings"]], ["CVE-2025-1"])

    def test_second_php_source(self):
        folder = Path("php/x/y")
        folder.mkdir(parents=True)
        Path("php/symfony").mkdir()
        (folder / "CVE-2026-5.yaml").write_text(
            "title: 'CVE-2026-5: Bad thing'\ncve: CVE-2026-5\nbranches:\n    1.x:\n        time: 2026\n"
            "        versions: ['>=1.0.0', '<1.2.5']\n    2.x:\n        versions: ['>=2.0.0', '<2.0.1']\n")
        row = {"client": "A", "asset": "y", "product": "x/y", "ecosystem": "Packagist",
               "internet_facing": True, "owner": ""}
        got = matching.match_php([{**row, "version": "1.2.0"}], "php", [])
        self.assertEqual([(f["cve"], f["fix"]) for f in got], [("CVE-2026-5", "1.2.5")])
        self.assertEqual(matching.match_php([{**row, "version": "1.2.5"}], "php", []), [])
        self.assertEqual(matching.match_php([{**row, "version": "1.2.0"}], "php", got), [])


if __name__ == "__main__":
    unittest.main()
