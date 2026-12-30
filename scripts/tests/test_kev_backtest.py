"""Offline tests of the PIR 1 matcher (kev_backtest.py, script version 4).

Run from the scripts folder:   python -m unittest discover -s tests -v
Standard library only. No network: every NVD record comes from a cache file written by the test,
and the matcher runs with --no-fetch. All KEV and NVD data below is synthetic.
"""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MATCHER = HERE.parent / "kev_backtest.py"
AS_OF = "2026-06-30"

WATCHLIST = """id,type,watch_string,version_min,version_max,pir_1,hurt_most_flag
W01,Software,google:chrome,120.0.0.0,146.0.0.0,YES,Not assessed
W02,OS,microsoft:windows_11,10.0.22631.100,10.0.26100.9000,YES,Not assessed
W03,Software,mozilla:firefox,150.0,151.0,YES,Not assessed
W04,Software,microsoft:edge,140.0.1,146.0.1,YES,Not assessed
W05,OS,apple:macos,15.0,15.6,YES,YES
W06,Software,adobe:acrobat,24.0.0,25.0.0,YES,Not assessed
W07,Software,adobe:acrobat_reader,24.0.0,25.0.0,YES,Not assessed
W08,Software,examplevendor:widget,1.0,2.0,YES,Not assessed
D01,Domain,example.org,,,NO,Not assessed
"""

ALIASES = """id,vendor_regex,product_regex,text_regex,cpe_vendor,cpe_product,nvd_check,branch_depth,note
W01,^Google,Chrom,,^google$,^chrome,yes,,
W02,^Microsoft,^Windows,,^microsoft$,^windows_11,yes,3,
W03,^Mozilla,Firefox,,^mozilla$,^firefox$,yes,,
W04,^Google,Chromium,,^microsoft$,^edge,no,,
W05,^Apple,macOS,,^apple$,^(macos|mac_os_x),yes,,
W05,^Apple,^Multiple Products$,macOS|multiple Apple products,^apple$,^(macos|mac_os_x),yes,,
W06,^Adobe,Acrobat,,^adobe$,^acrobat,yes,,
W07,^Adobe,Acrobat|Reader,,^adobe$,^acrobat_reader|^reader,yes,,
W08,^ExampleVendor,Widget,,^examplevendor$,^widget$,yes,,
"""


def kev_entry(cve, vendor, product, added, name="Test entry", desc="Synthetic description."):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": name,
            "shortDescription": desc, "dateAdded": added, "knownRansomwareCampaignUse": "Unknown"}


def nvd(*matches):
    """An NVD API record with the given cpeMatch entries (vulnerable unless stated)."""
    return {"vulnerabilities": [{"cve": {"configurations": [{"nodes": [{"cpeMatch": [
        dict({"vulnerable": True}, **m) for m in matches]}]}]}}]}


def cpe(vendor, product):
    return f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"


KEV = [
    # W01 Chrome: the oldest installed version (120) lies in the affected range -> confirmed
    kev_entry("CVE-2026-90001", "Google", "Chromium V8", "2026-03-01"),
    # W02 Windows 11: range "< 10.0.26100.7392" without lower bound. branch_depth 3 makes it start at
    # 10.0.26100.0, so the oldest build (22631) is NOT inside it -> possible_between (not confirmed)
    kev_entry("CVE-2026-90002", "Microsoft", "Windows", "2026-03-02"),
    # W03 Firefox: both installed versions above the fix -> not_affected
    kev_entry("CVE-2026-90003", "Mozilla", "Firefox", "2026-03-03"),
    # W01 + W04: Chromium entry counted for Edge with nvd_check=no -> W04 manual_review
    kev_entry("CVE-2026-90004", "Google", "Chromium", "2026-03-04"),
    # W05 umbrella entry that names macOS -> matches; one that names only iOS -> no match
    kev_entry("CVE-2026-90005", "Apple", "Multiple Products", "2026-03-05", desc="Affects iOS and macOS."),
    kev_entry("CVE-2026-90006", "Apple", "Multiple Products", "2026-03-06", desc="Affects iOS and iPadOS."),
    # W06 + W07: one KEV entry, two rows -> one alert, two pairs
    kev_entry("CVE-2026-90007", "Adobe", "Acrobat and Reader", "2026-03-07"),
    # W08: NVD lists another product only -> not_listed_in_nvd
    kev_entry("CVE-2026-90008", "ExampleVendor", "Widget", "2026-03-08"),
    # W03: NVD record without configurations -> possible_no_version_data
    kev_entry("CVE-2026-90009", "Mozilla", "Firefox", "2026-03-09"),
    # Outside the 12-month window -> ignored
    kev_entry("CVE-2024-90010", "Google", "Chromium V8", "2024-01-10"),
]

NVD = {
    "CVE-2026-90001": nvd({"criteria": cpe("google", "chrome"), "versionEndExcluding": "125.0.0.0"}),
    "CVE-2026-90002": nvd({"criteria": cpe("microsoft", "windows_11_24h2"), "versionEndExcluding": "10.0.26100.7392"}),
    "CVE-2026-90003": nvd({"criteria": cpe("mozilla", "firefox"), "versionEndExcluding": "149.0"}),
    "CVE-2026-90004": nvd({"criteria": cpe("google", "chrome"), "versionEndExcluding": "121.0.0.0"}),
    "CVE-2026-90005": nvd({"criteria": cpe("apple", "macos"), "versionEndExcluding": "15.2"}),
    "CVE-2026-90007": nvd({"criteria": cpe("adobe", "acrobat"), "versionEndExcluding": "24.5.0"},
                          {"criteria": cpe("adobe", "acrobat_reader"), "versionEndExcluding": "23.0.0"}),
    "CVE-2026-90008": nvd({"criteria": cpe("examplevendor", "other_product"), "versionEndExcluding": "9.0"}),
    "CVE-2026-90009": {"vulnerabilities": [{"cve": {}}]},
}


class MatcherTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        (d / "watchlist.csv").write_text(WATCHLIST, encoding="utf-8")
        (d / "aliases.csv").write_text(ALIASES, encoding="utf-8")
        (d / "kev.json").write_text(json.dumps({"catalogVersion": "test", "dateReleased": "2026-06-30",
                                                "count": len(KEV), "vulnerabilities": KEV}), encoding="utf-8")
        (d / "nvd.json").write_text(json.dumps(NVD), encoding="utf-8")
        cls.proc = subprocess.run(
            [sys.executable, str(MATCHER), "--watchlist", "watchlist.csv", "--aliases", "aliases.csv",
             "--kev", "kev.json", "--months", "12", "--as-of", AS_OF, "--nvd", "--nvd-cache", "nvd.json",
             "--no-fetch", "--out-prefix", "t"], cwd=d, capture_output=True, text=True)
        with open(d / "t_cves.csv", newline="", encoding="utf-8") as f:
            cls.cves = {r["cve"]: r for r in csv.DictReader(f)}
        with open(d / "t_pairs.csv", newline="", encoding="utf-8") as f:
            cls.pairs = {(r["cve"], r["row_id"]): r for r in csv.DictReader(f)}
        cls.summary = (d / "t_summary.txt").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_runs_cleanly(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)

    def test_window_and_alert_unit(self):
        self.assertNotIn("CVE-2024-90010", self.cves)                 # outside the window
        self.assertIn("KEV entries added in window        : 9", self.summary)
        self.assertEqual(len(self.cves), 8)                            # unique CVEs = alerts
        self.assertEqual(self.cves["CVE-2026-90007"]["rows"], "W06+W07")
        self.assertIn(("CVE-2026-90007", "W06"), self.pairs)
        self.assertIn(("CVE-2026-90007", "W07"), self.pairs)

    def test_confirmed(self):
        self.assertEqual(self.pairs[("CVE-2026-90001", "W01")]["version_state"], "confirmed")

    def test_branch_depth_prevents_false_confirmed(self):
        self.assertEqual(self.pairs[("CVE-2026-90002", "W02")]["version_state"], "possible_between")

    def test_not_affected(self):
        self.assertEqual(self.pairs[("CVE-2026-90003", "W03")]["version_state"], "not_affected")

    def test_manual_review_and_most_severe_state(self):
        self.assertEqual(self.pairs[("CVE-2026-90004", "W04")]["version_state"], "manual_review")
        self.assertEqual(self.pairs[("CVE-2026-90004", "W01")]["version_state"], "confirmed")
        self.assertEqual(self.cves["CVE-2026-90004"]["state"], "confirmed")    # most severe across rows

    def test_umbrella_rule(self):
        self.assertIn("CVE-2026-90005", self.cves)
        self.assertNotIn("CVE-2026-90006", self.cves)

    def test_two_rows_one_entry(self):
        self.assertEqual(self.pairs[("CVE-2026-90007", "W06")]["version_state"], "confirmed")
        self.assertEqual(self.pairs[("CVE-2026-90007", "W07")]["version_state"], "not_affected")

    def test_not_listed_and_no_version_data(self):
        self.assertEqual(self.pairs[("CVE-2026-90008", "W08")]["version_state"], "not_listed_in_nvd")
        self.assertEqual(self.pairs[("CVE-2026-90009", "W03")]["version_state"], "possible_no_version_data")

    def test_domain_rows_ignored(self):
        self.assertIn("Watch-list rows   : 8", self.summary)


if __name__ == "__main__":
    unittest.main()
