"""The self-refreshing demo and the daily schedule."""
import base64
import datetime as dt
import unittest
from pathlib import Path
from unittest import mock

from tests.test_report import Base
from threatbot import cli, demo, feeds

TODAY = dt.date(2027, 1, 4)


def record(vendor, product, versions, published="2026-12-30", score=9.8):
    return {"cveMetadata": {"datePublished": published}, "containers": {"cna": {
        "metrics": [{"cvssV3_1": {"baseScore": score}}], "affected": [
            {"vendor": vendor, "product": product, "defaultStatus": "unaffected",
             "versions": [{"status": "affected", **v} for v in versions]}]}}}


class Demo(Base):
    def test_versions_sit_just_below_the_fix(self):
        def pick(system, *versions):
            row = demo.make("A", system, "")
            return demo.affected_version(row, record(row["vendor"], row["product"], versions))
        by = {s[2]: s for s in demo.WEB + demo.EDGE}
        self.assertEqual(pick(by["Drupal core"], {"version": "11.5.0", "lessThan": "11.5.1"}), "11.5.0")
        self.assertEqual(pick(by["TeamCity"], {"version": "0", "lessThan": "2026.3, 2026.2.3"}), "2026.2.2")
        self.assertEqual(pick(by["NetScaler ADC"], {"version": "13.1", "lessThan": "64.28", "versionType": "patch"}), "13.1-64.27")
        self.assertEqual(pick(by["SMA1000"], {"version": "12.4.3-03670 (platform-hotfix) and older versions"}), "12.4.3-03670")
        self.assertEqual(pick(by["PAN-OS"], {"version": "11.2.0", "lessThan": "11.2.16-h4"}), "11.2.16-h3")
        self.assertIsNone(pick(by["PAN-OS"], {"version": "see advisory"}))

    def test_newest_listing_leads_and_old_cves_are_skipped(self):
        records = {"CVE-1": record("Fortinet", "FortiWeb", [{"version": "8.0.0", "lessThan": "8.0.6"}]),
                   "CVE-2": record("SonicWall", "SMA1000", [{"version": "12.4.0", "lessThanOrEqual": "12.4.3"}]),
                   "CVE-3": record("Palo Alto Networks", "PAN-OS", [{"version": "11.2.0", "lessThan": "11.2.9"}], "2024-01-01")}
        kev = {"vulnerabilities": [
            {"cveID": c, "vendorProject": v, "product": p, "vulnerabilityName": "", "dateAdded": d} for c, v, p, d in (
                ("CVE-1", "Fortinet", "FortiWeb", "2026-12-20"), ("CVE-2", "SonicWall", "SMA1000 Appliances", "2027-01-03"),
                ("CVE-3", "Palo Alto Networks", "PAN-OS", "2027-01-04"))]}
        with mock.patch.object(feeds, "get_cve", side_effect=records.get):
            found = demo.newest(demo.EDGE, demo.B, kev, {}, TODAY)
        self.assertEqual([f[2]["product"] for f in found], ["SMA1000", "FortiWeb"])

    def test_versions_hit_by_older_exploited_cves_are_avoided(self):
        row = demo.make("A", next(s for s in demo.WEB if s[2] == "Apache Tomcat"), "")
        new = record("Apache Software Foundation", "Apache Tomcat", [{"version": "8.5.0", "lessThanOrEqual": "8.5.100"},
                                                                     {"version": "10.1.0", "lessThan": "10.1.50"}])
        old = record("Apache Software Foundation", "Apache Tomcat", [{"version": "8.5.0", "lessThanOrEqual": "8.5.100"},
                                                                     {"version": "10.1.0", "lessThan": "10.1.35"}])
        self.assertEqual(demo.affected_version(row, new, [old]), "10.1.49")
        self.assertIsNone(demo.affected_version(row, old, [old]))

    def test_reset_only_touches_the_demo(self):
        demo.status.save({"systems": {f"{demo.A}|x|y": {}, "Real|x|y": {}}, "versions": {}})
        demo.reset()
        self.assertEqual(list(demo.status.load()["systems"]), ["Real|x|y"])

    def test_no_feeds_falls_back_to_the_saved_companies(self):
        Path("examples").mkdir()
        Path("examples/demo-stack.csv").write_text("client,vendor,product,version,managed\nA,Okta,Okta,,yes\n")
        with mock.patch.object(demo, "rows", side_effect=OSError("down")), mock.patch("builtins.print") as out:
            cli.main(["run", "--demo"])
        self.assertIn("last saved demo companies", str(out.call_args_list))


class Schedule(Base):
    def run_it(self, *answers, code=0):
        cli.save_setting("SLACK_BOT_TOKEN", "xoxb-1")
        done = mock.Mock(returncode=code, stderr="Access is denied")
        with mock.patch.object(cli, "on_windows", return_value=True), \
                mock.patch("builtins.input", side_effect=answers), mock.patch("builtins.print"), \
                mock.patch.object(cli.subprocess, "run", return_value=done) as call:
            cli.main(["schedule"])
        return [base64.b64decode(c.args[0][-1]).decode("utf-16-le") for c in call.call_args_list
                if "-EncodedCommand" in c.args[0]]  # Windows also runs icacls to lock .env

    def test_sets_a_weekday_task_and_can_test_it(self):
        scripts = self.run_it("8:15", "y", "y")
        self.assertIn("-At '8:15'", scripts[0])
        self.assertIn("Register-ScheduledTask", scripts[0])
        self.assertIn("Start-ScheduledTask", scripts[1])
        text = Path("daily.bat").read_bytes().decode()
        self.assertIn("run --slack --demo > output\\daily-log.txt", text)
        self.assertNotIn("\r\r\n", text)

    def test_bad_time_and_refusal_are_explained(self):
        with self.assertRaisesRegex(SystemExit, "24-hour"):
            self.run_it("8am")
        with self.assertRaisesRegex(SystemExit, "Access is denied"):
            self.run_it("", "n", code=1)

    def test_only_one_listener_runs(self):
        first = cli.only_one()
        self.addCleanup(first.close)
        self.assertIsNone(cli.only_one())


if __name__ == "__main__":
    unittest.main()
