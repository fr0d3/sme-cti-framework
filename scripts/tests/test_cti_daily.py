"""Offline tests of the daily run (cti_daily.py) against a stand-in for MISP.

Run from the scripts folder:   python -m unittest discover -s tests -v
Needs neither MISP nor PyMISP: a small fake "pymisp" module is installed before the script is
imported. It behaves like the real API where the script depends on it: the title search also
returns substring matches, feed hits sit under "Feed" on each attribute, and a feed's cache time
changes only when a refresh succeeds. All data below is synthetic (reserved documentation values).

What is tested
  - PIR 1 counting rule: CVEs added before the start date are not alerts
  - technical matcher states (nvd_unavailable) are skipped, not turned into alerts
  - exact title check: an existing "PIR1 CVE-2026-80021" does not hide a new "PIR1 CVE-2026-8002"
  - duplicate check and state-change note on a second run
  - event template: organisation only, analysis Initial, not published, IDS off, taxonomy tags
  - PIR 3: one alert per watch-list row with a feed hit, duplicate check on the next run
  - a feed that is not refreshed in time is reported as stale
  - dry run writes nothing to MISP; the daily log gets one line per run
  - no watch-list value ever appears in the run log or the daily log
  - the end-to-end path through the real matcher (kev_backtest.py) in a dry run
  - the start date and watch-list event ID must be set
"""
import contextlib
import csv
import importlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
WATCH_IP = "192.0.2.10"          # documentation address (RFC 5737), stands in for a watch-list value
WATCH_DOMAIN = "example.org"     # documentation domain (RFC 2606)


# ------------------------------------------------------------------ fake PyMISP
class Clock:
    t = 1_800_000_000.0


class FakeMISPEvent:
    def __init__(self):
        self.info, self.attributes, self.tags = "", [], []
        self.distribution = self.threat_level_id = self.analysis = None
        self.published = None

    def add_attribute(self, type_, value, **kw):
        self.attributes.append(dict(kw, type=type_, value=value))

    def add_tag(self, tag):
        self.tags.append(tag)


class FakeMISP:
    """One shared state per test, reset in setUp."""
    events, feeds_state, cache_calls, refresh_ok = {}, {}, [], set()

    def __init__(self, url, key, ssl=True):
        self.misp_instance_version = {"version": "2.5-fake"}

    def feeds(self):
        return [{"Feed": {"id": fid, "name": f["name"], "caching_enabled": True, "cache_timestamp": f["ts"]}}
                for fid, f in FakeMISP.feeds_state.items()]

    def cache_feed(self, fid):
        FakeMISP.cache_calls.append(str(fid))
        if str(fid) in FakeMISP.refresh_ok:                # this refresh "succeeds" shortly afterwards
            FakeMISP.feeds_state[str(fid)]["ts"] = int(Clock.t) + 60
        return {"message": "queued"}

    def search(self, controller, eventinfo, metadata):
        return [{"Event": {"id": eid, "info": e["info"]}} for eid, e in FakeMISP.events.items()
                if eventinfo in e["info"]]                  # substring search, like MISP

    def get_event(self, eid):
        e = FakeMISP.events[int(eid)]
        return {"Event": {"id": eid, "info": e["info"], "Tag": [{"name": t} for t in e["tags"]],
                          "Attribute": e["attributes"]}}

    def add_event(self, ev):
        eid = max(FakeMISP.events, default=100) + 1
        FakeMISP.events[eid] = {"info": ev.info, "tags": list(ev.tags), "attributes": ev.attributes,
                                "distribution": ev.distribution, "analysis": ev.analysis,
                                "published": ev.published, "threat_level_id": ev.threat_level_id}
        return {"Event": {"id": eid}}


fake = types.ModuleType("pymisp")
fake.MISPEvent, fake.PyMISP = FakeMISPEvent, FakeMISP
sys.modules["pymisp"] = fake
sys.path.insert(0, str(SCRIPTS))
daily = importlib.import_module("cti_daily")
daily.time = types.SimpleNamespace(time=lambda: Clock.t,
                                   sleep=lambda s: setattr(Clock, "t", Clock.t + s))
NS = daily.TAXONOMY
TODAY = date.today().isoformat()
WL_EVENT = 1

PIR1_CSV = """cve,date_added,kev_vendor,kev_product,kev_name,rows,hurt_most,state,row_states,ransomware_use
CVE-2026-8001,2026-12-08,Microsoft,Windows,Before the start date,A01,,confirmed,A01:confirmed,Unknown
CVE-2026-8002,2026-12-11,Google,Chromium V8,New entry,A02+A03,,possible_between,A02:possible_between; A03:manual_review,Known
CVE-2026-8003,2026-12-12,Microsoft,Windows,NVD not reached,A01,,nvd_unavailable,A01:nvd_unavailable,Unknown
"""


class DailyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wd = Path(self.tmp.name)
        os.environ.update(MISP_URL="https://misp.test", MISP_KEY="test-key")
        FakeMISP.events = {
            WL_EVENT: {"info": "PIR3 watch-list v1.0", "tags": [f'{NS}:pir="3"'], "attributes": [
                {"id": "11", "type": "ip-dst", "value": WATCH_IP, "comment": "N01", "Feed": []},
                {"id": "12", "type": "domain", "value": WATCH_DOMAIN, "comment": "D01", "Feed": []}]},
            # an existing event whose title contains "PIR1 CVE-2026-8002" as a substring
            50: {"info": "PIR1 CVE-2026-80021", "tags": [], "attributes": []},
        }
        FakeMISP.feeds_state = {"12": {"name": "Feed A", "ts": int(Clock.t) - 86400},
                                "63": {"name": "Feed B", "ts": int(Clock.t) - 86400}}
        FakeMISP.cache_calls, FakeMISP.refresh_ok = [], {"12", "63"}
        (self.wd / "pir1.csv").write_text(PIR1_CSV, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_daily(self, *args):
        argv = ["cti_daily.py", "--workdir", str(self.wd), "--start", "2026-12-11",
                "--watchlist-event", str(WL_EVENT), "--feed-timeout", "5", *args]
        old, sys.argv = sys.argv, argv
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    daily.main()
        finally:
            sys.argv = old
        return cm.exception.code

    def runs_dir(self, test=False):
        return self.wd / "runs" / "_tests" if test else self.wd / "runs"

    def log_text(self, test=False):
        return (self.runs_dir(test) / TODAY / f"run_{TODAY}.log").read_text(encoding="utf-8")

    def daily_rows(self, test=False):
        with open(self.runs_dir(test) / "daily_log.csv", newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def created(self):
        return {eid: e for eid, e in FakeMISP.events.items() if eid not in (WL_EVENT, 50)}

    # ---------------------------------------------------------------- PIR 1
    def test_pir1_counting_rule_and_template(self):
        self.assertEqual(self.run_daily("--pir1-csv", str(self.wd / "pir1.csv"), "--skip-pir3"), 0)
        made = self.created()
        self.assertEqual([e["info"] for e in made.values()], ["PIR1 CVE-2026-8002"])   # not 8001, not 8003
        e = next(iter(made.values()))
        self.assertEqual((e["distribution"], e["analysis"], e["published"], e["threat_level_id"]), (0, 0, False, 4))
        self.assertEqual(sorted(e["tags"]), sorted([f'{NS}:pir="1"', f'{NS}:route="internal"',
                                                    f'{NS}:state="possible_between"']))
        self.assertTrue(all(a.get("to_ids") is False for a in e["attributes"]))
        row = self.daily_rows()[-1]
        self.assertEqual((row["pir1_lines"], row["pir1_before_start"], row["pir1_skipped"], row["pir1_created"]),
                         ("3", "1", "1", "1"))

    def test_pir1_duplicate_and_state_change(self):
        self.run_daily("--pir1-csv", str(self.wd / "pir1.csv"), "--skip-pir3")
        changed = PIR1_CSV.replace(",possible_between,A02:possible_between", ",confirmed,A02:confirmed")
        (self.wd / "pir1b.csv").write_text(changed, encoding="utf-8")
        self.run_daily("--pir1-csv", str(self.wd / "pir1b.csv"), "--skip-pir3")
        self.assertEqual(len(self.created()), 1)
        row = self.daily_rows()[-1]
        self.assertEqual((row["pir1_existing"], row["pir1_state_changes"], row["pir1_created"]), ("1", "1", "0"))
        self.assertIn("different from its tag", self.log_text())

    def test_dry_run_writes_nothing(self):
        self.run_daily("--pir1-csv", str(self.wd / "pir1.csv"), "--dry-run")
        self.assertEqual(self.created(), {})
        self.assertEqual(FakeMISP.cache_calls, [])                  # no feed refresh in a dry run
        self.assertIn("WOULD CREATE 'PIR1 CVE-2026-8002'", self.log_text(test=True))
        self.assertEqual(self.daily_rows(test=True)[-1]["mode"], "dry-run")

    # ---------------------------------------------------------------- PIR 3
    def test_pir3_hit_duplicate_and_no_values_in_logs(self):
        FakeMISP.events[WL_EVENT]["attributes"][0]["Feed"] = [{"id": "12", "name": "Feed A"}]
        self.assertEqual(self.run_daily("--skip-pir1"), 0)
        made = self.created()
        self.assertEqual([e["info"] for e in made.values()], ["PIR3 hit N01"])
        e = next(iter(made.values()))
        self.assertEqual(sorted(e["tags"]), sorted([f'{NS}:pir="3"', f'{NS}:route="internal"']))
        self.run_daily("--skip-pir1")                                # second run: no duplicate
        self.assertEqual(len(self.created()), 1)
        rows = self.daily_rows()
        self.assertEqual((rows[0]["pir3_created"], rows[1]["pir3_existing"]), ("1", "1"))
        self.assertEqual(rows[0]["feeds_refreshed"], "12 63")
        for text in (self.log_text(), (self.runs_dir() / "daily_log.csv").read_text(encoding="utf-8")):
            self.assertNotIn(WATCH_IP, text)
            self.assertNotIn(WATCH_DOMAIN, text)

    def test_stale_feed_reported(self):
        FakeMISP.refresh_ok = {"12"}                                 # feed 63 never finishes
        self.run_daily("--skip-pir1")
        row = self.daily_rows()[-1]
        self.assertEqual((row["feeds_refreshed"], row["feeds_stale"]), ("12", "63"))
        self.assertIn("WARNING feed 63", self.log_text())

    # ---------------------------------------------------------------- settings
    def test_settings_must_be_set(self):
        argv = ["cti_daily.py", "--workdir", str(self.wd), "--start", "YYYY-MM-DD", "--watchlist-event", "1"]
        old, sys.argv = sys.argv, argv
        try:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                daily.main()
        finally:
            sys.argv = old
        self.assertEqual(cm.exception.code, 2)                       # argparse error, nothing run
        self.assertFalse((self.wd / "runs").exists())

    # ---------------------------------------------------------------- end to end
    def test_end_to_end_with_real_matcher(self):
        for name in ("kev_backtest.py",):
            (self.wd / name).write_bytes((SCRIPTS / name).read_bytes())
        (self.wd / "watchlist_pir1.csv").write_text(
            "id,type,watch_string,version_min,version_max,pir_1,hurt_most_flag\n"
            "A02,Software,google:chrome,130.0.0.0,140.0.0.0,YES,Not assessed\n", encoding="utf-8")
        (self.wd / "aliases.csv").write_text(
            "id,vendor_regex,product_regex,text_regex,cpe_vendor,cpe_product,nvd_check,branch_depth,note\n"
            "A02,^Google,Chrom,,^google$,^chrome,yes,,\n", encoding="utf-8")
        kev = {"catalogVersion": "test", "dateReleased": TODAY, "count": 1, "vulnerabilities": [
            {"cveID": "CVE-2026-9002", "vendorProject": "Google", "product": "Chromium V8",
             "vulnerabilityName": "Synthetic", "shortDescription": "x", "dateAdded": TODAY,
             "knownRansomwareCampaignUse": "Unknown"}]}
        (self.wd / "kev.json").write_text(json.dumps(kev), encoding="utf-8")
        day = self.runs_dir(test=True) / TODAY
        day.mkdir(parents=True)
        (day / f"nvd_dry_{TODAY}.json").write_text(json.dumps({"CVE-2026-9002": {"vulnerabilities": [{"cve": {
            "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "135.0.0.0"}]}]}]}}]}}),
            encoding="utf-8")                                        # pre-filled cache: no network needed
        code = self.run_daily("--dry-run", "--kev-file", str(self.wd / "kev.json"), "--start", TODAY)
        self.assertEqual(code, 0, self.log_text(test=True))
        self.assertIn("WOULD CREATE 'PIR1 CVE-2026-9002'", self.log_text(test=True))
        self.assertIn("(rows A02, confirmed)", self.log_text(test=True))


if __name__ == "__main__":
    unittest.main()
