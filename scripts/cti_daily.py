#!/usr/bin/env python3
"""
CTI daily run  (cti_daily.py, version 1.0.2)
============================================
One command per day. It
  1. asks MISP to refresh its cached feeds (Feodo, ThreatFox, CISA KEV) and checks that
     each refresh really happened,
  2. downloads today's KEV catalogue and runs the frozen PIR 1 matcher on it
     (kev_backtest.py v4, unchanged, with the frozen watch-list and alias table),
  3. turns new PIR 1 matches into MISP alert events (one event per CVE),
  4. turns new feed hits on the PIR 3 watch-list event into MISP alert events
     (one event per watch-list row),
  5. writes a run log and one line in runs/daily_log.csv.

Version 1.0.2 (public version): the same program as 1.0.1, which ran the case study's live monitoring,
with the organisation-specific values moved into the ADOPTER SETTINGS block below (taxonomy
namespace, start date, watch-list event ID, input file names) and a check that a real start date is
set. The counting rules, the event template and every MISP call are unchanged.

Folders (1.0.1): each live day gets its own folder, runs/<date>/, holding that day's KEV copy,
NVD cache, matcher output and run log. Dry and test runs go to runs/_tests/<date>/ with their
own runs/_tests/daily_log.csv, so test data never mixes with monitoring data.
The decision on each alert (triage) stays with the analyst, in MISP.

It never: changes the matcher or its inputs, edits or deletes existing MISP events,
publishes events, shares anything outside the organisation, or writes watch-list
values (domains, IPs) into its logs.

Counting rules (frozen together with this file)
  PIR 1  An alert is a CVE whose KEV dateAdded is on or after --start. One event per CVE,
         created on the first day it appears. A later change of the matcher's state is
         reported in the run log, not applied to the event.
  PIR 3  An alert is a watch-list row with at least one feed hit. One event per row.
         Feeds that list the row later are reported in the run log, not applied.

Usage (from the folder that holds kev_backtest.py, watchlist_pir1.csv and aliases.csv)
  python cti_daily.py --dry-run     everything except writing to MISP
  python cti_daily.py               the daily run (scheduled)
  Tests: --test prefixes created events with "TEST " (delete them afterwards);
         --pir1-csv FILE loads an existing matcher output instead of running the matcher;
         --watchlist-event ID points the PIR 3 check at another event.

Environment
  MISP_URL      e.g. https://misp.local
  MISP_KEY      API key of a site-admin user (needed to see feed hits and cache times)
  MISP_VERIFY   "false" while MISP uses a self-signed certificate, or a path to its certificate
  NVD_API_KEY   optional; the matcher uses it if set
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import date, datetime, timezone
from pathlib import Path

try:
    from pymisp import MISPEvent, PyMISP
except ImportError:
    sys.exit("PyMISP is missing. Install it with:  pip install pymisp")

VERSION = "1.0.2"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# ---------------------------------------------------------------- ADOPTER SETTINGS
# Change these values, nothing else. Each can also be given on the command line.
TAXONOMY = "sme-cti"          # namespace of the routing taxonomy (taxonomy/sme-cti/machinetag.json)
START_DATE = "YYYY-MM-DD"     # first day of monitoring = first KEV dateAdded that counts as a PIR 1 alert
WATCHLIST_EVENT_ID = 0        # MISP event ID of the PIR 3 watch-list event
MATCHER = "kev_backtest.py"
WATCHLIST = "watchlist_pir1.csv"
ALIASES = "aliases.csv"
INPUT_VERSIONS = "kev_backtest.py v4, aliases v1.0, watch-list v1.0"   # written into every PIR 1 event
# ---------------------------------------------------------------------------------

# The matcher states that exist as state tags in the routing taxonomy. Other states ("nvd_unavailable",
# "product_match") mean a technical problem, not a classification, so they are not loaded.
STATES = {"confirmed", "possible_between", "manual_review", "not_listed_in_nvd",
          "possible_no_version_data", "not_affected"}
DAILY_FIELDS = ["run_utc", "run_date", "mode", "version", "kev_catalogue", "kev_count", "matcher_csv",
                "pir1_lines", "pir1_before_start", "pir1_skipped", "pir1_existing", "pir1_state_changes",
                "pir1_created", "pir3_values", "pir3_rows_hit", "pir3_existing", "pir3_created",
                "feeds_refreshed", "feeds_stale", "error"]


class RunLog:
    """Prints to the screen and appends to the day's log file."""

    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def __call__(self, msg=""):
        try:
            print(msg, flush=True)
        except (UnicodeEncodeError, AttributeError, OSError):
            pass
        self.f.write(msg + "\n")
        self.f.flush()


def ok(resp, what):
    """MISP reports refusals as {'errors': ...}; turn them into a clear failure."""
    if isinstance(resp, dict) and resp.get("errors"):
        raise RuntimeError(f"MISP refused {what}: {resp['errors']}")
    return resp


def connect():
    url, key = os.environ.get("MISP_URL"), os.environ.get("MISP_KEY")
    if not url or not key:
        raise RuntimeError("Set MISP_URL and MISP_KEY first (see the top of this file).")
    v = os.environ.get("MISP_VERIFY", "true")
    verify = {"false": False, "true": True}.get(v.lower(), v)
    if verify is False:
        try:
            import urllib3
            urllib3.disable_warnings()
        except ImportError:
            pass
    return PyMISP(url, key, ssl=verify)


# ------------------------------------------------------------------ feed caches
def cached_feeds(misp):
    """Feeds with caching on, with the time of their last successful cache (0 = never)."""
    out = {}
    for item in ok(misp.feeds(), "the feed list"):
        f = item.get("Feed", item)
        if f.get("caching_enabled") in (True, 1, "1"):
            ts = f.get("cache_timestamp")
            out[str(f["id"])] = {"name": f.get("name", "?"), "ts": int(ts) if ts else 0}
    return out


def age(ts):
    return "never" if not ts else f"{(time.time() - ts) / 3600:.1f} h ago"


def wait_for_refresh(misp, before, timeout_min, log):
    """MISP updates a feed's cache time only when caching succeeded, so 'time changed' = 'refreshed'."""
    pending = set(before)
    deadline = time.time() + timeout_min * 60
    while pending and time.time() < deadline:
        time.sleep(15)
        now = cached_feeds(misp)
        pending = {fid for fid in pending if now.get(fid, {}).get("ts", 0) <= before[fid]["ts"]}
    refreshed = [fid for fid in before if fid not in pending]
    for fid in sorted(pending):
        log(f"  WARNING feed {fid} ({before[fid]['name']}) was not refreshed within {timeout_min} min; "
            f"last cache {age(before[fid]['ts'])}. Check Administration > Jobs and the MISP error log.")
    log(f"Feed refresh: {len(refreshed)} refreshed, {len(pending)} not refreshed.")
    return refreshed, sorted(pending)


# --------------------------------------------------------------------- events
def find_event(misp, info):
    """Exact match on the event title, whatever matching MISP itself applies to the search."""
    res = ok(misp.search(controller="events", eventinfo=info, metadata=True), f"the search for '{info}'")
    if isinstance(res, dict):
        res = res.get("response", [])
    for item in res or []:
        ev = item.get("Event", item)
        if ev.get("info") == info:
            return ev
    return None


def new_event(info):
    ev = MISPEvent()
    ev.info = info
    ev.distribution = 0       # your organisation only
    ev.threat_level_id = 4    # undefined: priority is decided at triage, not by this script
    ev.analysis = 0           # initial = not yet triaged; the analyst sets it to completed
    ev.published = False
    return ev


def create(misp, ev, dry, log, label):
    if dry:
        log(f"  {label}: WOULD CREATE '{ev.info}'")
        return
    res = ok(misp.add_event(ev), f"creating '{ev.info}'")
    eid = res["Event"]["id"] if isinstance(res, dict) else getattr(res, "id", "?")
    log(f"  {label}: created event {eid} '{ev.info}'")


# ---------------------------------------------------------------------- PIR 1
def run_matcher(a, wd, runs, today, prefix, log, st):
    if a.kev_file:
        kev_path = Path(a.kev_file)
    else:
        kev_path = runs / f"KEV_{today}.json"
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": f"cti-daily/{VERSION}"})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
        json.loads(raw)                                   # refuse to continue on a broken download
        kev_path.write_bytes(raw)
    kev = json.loads(kev_path.read_bytes())
    st["kev_catalogue"], st["kev_count"] = kev.get("catalogVersion"), kev.get("count")
    log(f"KEV catalogue {st['kev_catalogue']} with {st['kev_count']} entries ({kev_path.name})")

    out_prefix = runs / f"{prefix}_{today}"
    cmd = [sys.executable, str(wd / a.matcher), "--watchlist", str(wd / a.watchlist),
           "--aliases", str(wd / a.aliases), "--kev", str(kev_path), "--months", "1", "--nvd",
           "--nvd-cache", str(runs / f"nvd_{prefix}_{today}.json"), "--out-prefix", str(out_prefix)]
    log("Matcher: " + " ".join(cmd))
    r = subprocess.run(cmd, cwd=wd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    log(r.stdout.rstrip())
    if r.stderr.strip():
        log(r.stderr.rstrip())
    if r.returncode:
        raise RuntimeError(f"the matcher stopped with exit code {r.returncode}")
    return Path(f"{out_prefix}_cves.csv")


def load_pir1(misp, csv_path, start, tprefix, dry, log, st):
    st["matcher_csv"] = csv_path.name
    with open(csv_path, newline="", encoding="utf-8") as f:
        lines = list(csv.DictReader(f))
    st["pir1_lines"] = len(lines)
    log(f"PIR 1: {len(lines)} matched CVEs in {csv_path.name}; counting from dateAdded {start}")
    for r in sorted(lines, key=lambda x: (x["date_added"], x["cve"])):
        cve, added, state = r["cve"].strip(), r["date_added"].strip(), r["state"].strip()
        if added < start:                                  # ISO dates compare correctly as text
            st["pir1_before_start"] += 1
            continue
        if state not in STATES:
            st["pir1_skipped"] += 1
            log(f"  PIR 1 {cve}: skipped, '{state}' is not a triage state (NVD not reached?). "
                f"A later run picks it up.")
            continue
        info = f"{tprefix}PIR1 {cve}"
        old = find_event(misp, info)
        if old:
            st["pir1_existing"] += 1
            tags = [t.get("name") for t in ok(misp.get_event(old["id"]), "an event")["Event"].get("Tag", [])]
            if f'{TAXONOMY}:state="{state}"' not in tags:
                st["pir1_state_changes"] += 1
                log(f"  PIR 1 {cve}: event {old['id']} exists; today's matcher state is '{state}', "
                    f"different from its tag. Note it at triage.")
            continue
        ev = new_event(info)
        ev.add_attribute("vulnerability", cve, to_ids=False, comment=f"Watch-list rows: {r['rows']}")
        ev.add_attribute("text", "\n".join([
            f"KEV entry: {r['kev_vendor']} {r['kev_product']}: {r['kev_name']}",
            f"Added to KEV: {added}; known ransomware use: {r.get('ransomware_use') or '-'}",
            f"Matcher state: {state}; per row: {r['row_states']}; hurt-most: {r.get('hurt_most') or 'no'}",
            f"Source: {csv_path.name} ({INPUT_VERSIONS})",
        ]), to_ids=False, disable_correlation=True, comment="KEV entry and matcher result")
        for tag in (f'{TAXONOMY}:pir="1"', f'{TAXONOMY}:route="internal"', f'{TAXONOMY}:state="{state}"'):
            ev.add_tag(tag)
        create(misp, ev, dry, log, f"PIR 1 {cve} (rows {r['rows']}, {state})")
        st["pir1_created"] += 1


# ---------------------------------------------------------------------- PIR 3
def check_pir3(misp, wl_id, tprefix, today, dry, log, st):
    ev = ok(misp.get_event(wl_id), f"watch-list event {wl_id}")["Event"]
    attrs = ev.get("Attribute", [])
    st["pir3_values"] = len(attrs)
    log(f"PIR 3: {len(attrs)} values in event {wl_id} '{ev.get('info')}'")
    if any(a.get("disable_correlation") for a in attrs):
        log("  WARNING some watch-list values have correlation switched off; MISP never checks them against feeds.")
    hits = {}
    for a in attrs:
        feeds = a.get("Feed") or []                        # MISP attaches feed hits here
        if not feeds:
            continue
        row = (a.get("comment") or "").strip() or f"attribute {a.get('id')}"
        h = hits.setdefault(row, {"type": a["type"], "value": a["value"], "feeds": set()})
        h["feeds"].update(f"feed {f.get('id')} ({f.get('name')})" for f in feeds)
    st["pir3_rows_hit"] = len(hits)
    if not hits:
        log("  no feed hits on the watch-list today")
    for row in sorted(hits):
        h = hits[row]
        feeds = ", ".join(sorted(h["feeds"]))
        info = f"{tprefix}PIR3 hit {row}"
        old = find_event(misp, info)
        if old:
            st["pir3_existing"] += 1
            log(f"  PIR 3 {row}: event {old['id']} exists; listed today in {feeds}")
            continue
        new = new_event(info)
        new.add_attribute(h["type"], h["value"], to_ids=False, comment=row)
        new.add_attribute("text", f"Feed hit on watch-list row {row} ({h['type']}) in {feeds}. "
                                  f"Found by the daily run on {today}; watch-list event {wl_id}.",
                          to_ids=False, disable_correlation=True, comment="Feed hit details")
        for tag in (f'{TAXONOMY}:pir="3"', f'{TAXONOMY}:route="internal"'):
            new.add_tag(tag)
        create(misp, new, dry, log, f"PIR 3 {row} ({feeds})")
        st["pir3_created"] += 1


# ----------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--matcher", default=MATCHER)
    ap.add_argument("--watchlist", default=WATCHLIST)
    ap.add_argument("--aliases", default=ALIASES)
    ap.add_argument("--start", default=START_DATE, help="first KEV dateAdded that counts as a PIR 1 alert")
    ap.add_argument("--watchlist-event", type=int, default=WATCHLIST_EVENT_ID, help="ID of the PIR 3 watch-list event")
    ap.add_argument("--pir1-csv", help="load this matcher output instead of running the matcher")
    ap.add_argument("--kev-file", help="use this KEV JSON instead of downloading it")
    ap.add_argument("--dry-run", action="store_true", help="write nothing to MISP")
    ap.add_argument("--test", action="store_true", help='prefix created events with "TEST "')
    ap.add_argument("--skip-pir1", action="store_true")
    ap.add_argument("--skip-pir3", action="store_true")
    ap.add_argument("--no-feed-refresh", action="store_true")
    ap.add_argument("--feed-timeout", type=int, default=20, help="minutes to wait for the feed refresh")
    a = ap.parse_args()
    if not a.skip_pir1 and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", a.start):
        ap.error("set START_DATE in the ADOPTER SETTINGS block (or pass --start YYYY-MM-DD)")
    if not a.skip_pir3 and a.watchlist_event <= 0:
        ap.error("set WATCHLIST_EVENT_ID in the ADOPTER SETTINGS block (or pass --watchlist-event ID)")

    wd = Path(a.workdir).resolve()
    today = date.today().isoformat()
    mode = "dry-run" if a.dry_run else ("test" if a.test else "live")
    runs = wd / "runs" if mode == "live" else wd / "runs" / "_tests"   # test data never mixes with live data
    day_dir = runs / today                                            # one folder per day
    day_dir.mkdir(parents=True, exist_ok=True)
    prefix = {"live": "live", "test": "test", "dry-run": "dry"}[mode]
    tprefix = "TEST " if a.test else ""
    log = RunLog(day_dir / f"run_{today}.log")
    st = defaultdict(int)
    st.update(run_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"), run_date=today,
              mode=mode, version=VERSION, error="", feeds_refreshed="", feeds_stale="",
              kev_catalogue="", kev_count="", matcher_csv="")
    log(f"=== cti_daily {VERSION} | {st['run_utc']} | mode {mode}")
    rc = 0
    try:
        misp = connect()
        log(f"MISP {misp.misp_instance_version.get('version', '?')} at {os.environ['MISP_URL']}")
        before = {}
        refresh = not (a.skip_pir3 or a.dry_run or a.no_feed_refresh)
        if not a.skip_pir3:
            before = cached_feeds(misp)
            for fid, f in sorted(before.items()):
                log(f"  cached feed {fid} ({f['name']}): last cache {age(f['ts'])}")
            if refresh:
                for fid in before:                       # each feed separately: one failure cannot empty the others
                    ok(misp.cache_feed(int(fid)), f"caching feed {fid}")
                log(f"Feed refresh requested for {len(before)} feeds; continuing while MISP works.")
        if not a.skip_pir1:
            csv_path = Path(a.pir1_csv) if a.pir1_csv else run_matcher(a, wd, day_dir, today, prefix, log, st)
            load_pir1(misp, csv_path, a.start, tprefix, a.dry_run, log, st)
        if not a.skip_pir3:
            if refresh and before:
                refreshed, stale = wait_for_refresh(misp, before, a.feed_timeout, log)
                st["feeds_refreshed"], st["feeds_stale"] = " ".join(refreshed), " ".join(stale)
            check_pir3(misp, a.watchlist_event, tprefix, today, a.dry_run, log, st)
    except Exception as e:                                # noqa: BLE001 - log every failure, then stop
        st["error"] = f"{type(e).__name__}: {e}"
        log(f"ERROR {st['error']}")
        rc = 1
    finally:
        new_file = not (runs / "daily_log.csv").exists()
        with open(runs / "daily_log.csv", "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=DAILY_FIELDS, extrasaction="ignore")
            if new_file:
                w.writeheader()
            w.writerow({k: st[k] for k in DAILY_FIELDS})   # counts default to 0
        made = "would create" if a.dry_run else "created"
        log(f"Summary: PIR 1 {made} {st['pir1_created']}, existing {st['pir1_existing']}, "
            f"before start {st['pir1_before_start']}, skipped {st['pir1_skipped']} | "
            f"PIR 3 rows hit {st['pir3_rows_hit']}, {made} {st['pir3_created']}, existing {st['pir3_existing']}"
            + (" | DRY RUN: nothing written to MISP" if a.dry_run else ""))
    sys.exit(rc)


if __name__ == "__main__":
    main()