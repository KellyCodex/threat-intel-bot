"""Version rules. Each case copies the shape of a real CVE record."""
import unittest

from threatbot.versions import AFFECTED, CONFIRM, SAFE, check_versions, fix_key, includes_fix, package_status, release_key


def entry(*versions, default="unaffected"):
    return {"defaultStatus": default, "versions": [{"status": "affected", **v} for v in versions]}


def fixed_at(*versions):
    return [{"at": v, "status": "unaffected"} for v in versions]


class Versions(unittest.TestCase):
    def check(self, item, cases):
        for version, wanted in cases.items():
            self.assertEqual(check_versions(version, item)[0], wanted, version)

    def test_hotfix_only_fixes_its_own_release(self):  # shape of CVE-2025-0108
        e = entry({"version": "10.2.0", "lessThan": "10.2.7-h24",
                   "changes": fixed_at("10.2.7-h24", "10.2.8-h21", "10.2.13-h3")})
        self.check(e, {"10.2.8": AFFECTED, "10.2.8-h20": AFFECTED, "10.2.8-h21": SAFE,
                       "10.2.11": AFFECTED, "10.2.14": SAFE, "11.0.1": SAFE})
        self.assertEqual(check_versions("10.2.8", e)[1], "10.2.8-h21")

    def test_list_of_fixes_in_one_field(self):  # shape of CVE-2026-63077
        e = entry({"version": "0", "lessThan": "2026.1.3, 2025.11.7"})
        self.check(e, {"2023.11.3": AFFECTED, "2025.11.7": SAFE, "2026.1.2": AFFECTED,
                       "2026.1.3": SAFE, "2026.2": SAFE})

    def test_citrix_builds(self):  # shape of CVE-2023-4966
        e = entry({"version": "14.1", "lessThan": "8.50", "versionType": "patch"},
                  {"version": "13.1", "lessThan": "49.15", "versionType": "patch"},
                  {"version": "13.1-FIPS", "lessThan": "37.164", "versionType": "patch"})
        self.check(e, {"13.1-48.47": AFFECTED, "13.1-49.15": SAFE, "14.1-8.10": AFFECTED,
                       "14.1-8.50": SAFE})

    def test_citrix_builds_from_zero(self):  # shape of CVE-2026-88779
        e = entry({"version": "0", "lessThan": "14.1-73.41", "versionType": "Patch"},
                  {"version": "0", "lessThan": "13.1-64.28", "versionType": "Patch"},
                  {"version": "0", "lessThan": "13.1-37.282", "versionType": "Patch"})
        self.check(e, {"13.1-48.47": AFFECTED, "13.1-64.28": SAFE, "14.1-70.1": AFFECTED})

    def test_ranges_split_in_half(self):  # shape of CVE-2022-26134
        e = entry({"version": "unspecified", "lessThan": "7.4.17"},
                  {"version": "7.13.0", "lessThan": "unspecified"},
                  {"version": "unspecified", "lessThan": "7.13.7"}, default=None)
        self.check(e, {"7.13.6": AFFECTED, "7.13.7": SAFE, "7.4.17": SAFE, "8.5.3": SAFE})

    def test_text_ranges(self):  # shape of CVE-2023-22527
        e = {"versions": [{"version": "< 8.0.0", "status": "unaffected"},
                          {"version": ">= 8.0.0", "status": "affected"},
                          {"version": ">= 8.5.4", "status": "unaffected"}]}
        self.check(e, {"7.19.1": SAFE, "8.5.3": AFFECTED, "8.5.4": SAFE})

    def test_all_other_versions(self):  # shape of CVE-2026-21589
        e = {"versions": [{"version": "All other versions", "status": "affected"},
                          {"version": "Patch version 10.2.19 and later", "status": "unaffected"},
                          {"version": "Patch version 9.2.26 and later", "status": "unaffected"}]}
        self.check(e, {"8.5.3": AFFECTED, "9.2.26": SAFE, "10.1.0": AFFECTED, "10.2.19": SAFE})

    def test_up_to_and_including(self):
        e = entry({"version": "7.4.0", "lessThanOrEqual": "7.4.2"}, {"version": "7.6.0"}, default=None)
        self.check(e, {"7.4.2": AFFECTED, "7.4.3": SAFE, "7.6.0": AFFECTED, "7.0.5": CONFIRM})

    def test_ranges_in_words(self):  # shape of CVE-2026-84869
        self.check(entry({"version": "All versions prior to 26.6.5"}), {"23.9.7": AFFECTED, "26.6.5": SAFE})
        self.check(entry({"version": "2.4 and earlier"}), {"2.4": AFFECTED, "2.5": SAFE})
        self.check(entry({"version": "12.4.3-03670 (platform-hotfix) and older versions"}),  # CVE-2026-152654
                   {"12.4.3-03453": AFFECTED, "12.4.3-03670": AFFECTED, "12.4.3-03700": SAFE})
        lines = entry({"version": "12.4.3-03453 (platform-hotfix) and older versions"},  # CVE-2026-83548
                      {"version": "12.5.0-02835 (platform-hotfix) and older versions"}, default="unknown")
        self.check(lines, {"12.4.3-03400": AFFECTED, "12.4.3-03670": SAFE, "12.5.0-02800": AFFECTED, "12.5.0-02900": SAFE})
        self.assertEqual(check_versions("12.4.3-03400", lines)[1], "after 12.4.3-03453")

    def test_spans_in_words(self):  # shape of CVE-2026-21610
        e = {"versions": [{"version": "9.2.0 to 9.2.26", "status": "affected"},
                          {"version": "9.2.27 to 9.2.31", "status": "unaffected"}]}
        self.check(e, {"9.2.25": AFFECTED, "9.2.26": AFFECTED, "9.2.28": SAFE, "8.5.3": CONFIRM})

    def test_only_the_same_release_line_dates_a_version(self):
        citrix = entry({"version": "13.1", "lessThan": "62.23", "versionType": "patch"})
        self.assertTrue(includes_fix("13.1-64.23", citrix))
        self.assertFalse(includes_fix("13.1-60.1", citrix))
        self.assertFalse(includes_fix("14.1-70.1", citrix))
        e = entry({"version": "7.4.0", "lessThanOrEqual": "7.4.9"}, {"version": "11.0", "lessThan": "11.0.5"})
        for version, wanted in {"7.4.10": True, "7.4.9": False, "7.6.0": False, "10.2.8": False, "11.0.5": True}.items():
            self.assertEqual(includes_fix(version, e), wanted, version)

    def test_unclear_is_never_called_safe(self):
        self.check(entry({"version": "FortiOS 6.2.0 and below."}), {"7.4.2": CONFIRM})
        self.check(entry({"version": "1.0", "lessThan": "2.0"}), {"": CONFIRM, "latest": CONFIRM})
        self.check({"versions": []}, {"1.0": CONFIRM})

    def test_php_style_ranges(self):  # shape of CVE-2026-109618
        e = entry({"version": "8.2.*", "lessThan": "8.2.35"}, {"version": "8.3.*", "lessThan": "8.3.36"})
        self.check(e, {"8.2.10": AFFECTED, "8.2.35": SAFE, "8.3.35": AFFECTED, "8.3.36": SAFE,
                       "7.4.33": CONFIRM})  # out of support: never call it safe

    def test_package_versions(self):
        k = release_key
        self.assertLess(k("3.6.22.dev7"), k("3.6.22"))
        self.assertLess(k("7.0.0-preview"), k("7.0.0"))
        self.assertLess(k("5.0.0b1"), k("5.0.0"))
        self.assertLess(k("8.0.9"), k("8.0.21"))
        self.assertEqual(k("19.0"), k("19.0.0"))
        a = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "3.6.18"}]}]}
        self.assertEqual(package_status(a, "3.6.18"), (True, "after 3.6.18"))
        self.assertFalse(package_status(a, "3.6.19")[0])

    def test_newest_fix_wins(self):
        self.assertEqual(max(["after 7.4.9", "after 7.4.10", "7.4.3"], key=fix_key), "after 7.4.10")


class TestReleases(unittest.TestCase):
    """Apache Tomcat ranges start at milestones such as 11.0.0-M1."""

    def check(self, version, *ranges):
        items = [{"status": "affected", "version": lo, "lessThanOrEqual": hi} for lo, hi in ranges]
        return check_versions(version, {"defaultStatus": "unaffected", "versions": items})

    def test_ranges_that_start_at_a_milestone(self):
        tomcat = ("11.0.0-M1", "11.0.29"), ("9.0.0.M1", "9.0.124")
        self.assertEqual(self.check("11.0.29", *tomcat), (AFFECTED, "after 11.0.29"))
        self.assertEqual(self.check("11.0.30", *tomcat), (SAFE, None))
        self.assertEqual(self.check("9.0.0", *tomcat)[0], AFFECTED)
        self.assertEqual(self.check("8.5.100", *tomcat)[0], CONFIRM)

    def test_ranges_that_end_at_a_milestone(self):
        only_early = ("11.0.0-M1", "11.0.0-M11"), ("10.1.0-M1", "10.1.13")
        self.assertEqual(self.check("11.0.0", *only_early)[0], SAFE)
        self.assertEqual(self.check("10.1.13", *only_early)[0], AFFECTED)

    def test_a_test_release_in_use_is_checked_by_hand(self):
        self.assertEqual(self.check("11.0.0-M3", ("11.0.0-M1", "11.0.29"))[0], CONFIRM)
