#!/usr/bin/env python3
"""
PIR 1 KEV backtest  (script version 4)
======================================
Replays CISA's Known Exploited Vulnerabilities (KEV) catalogue against a
watch-list and prints the PIR 1 funnel. Standard library only.

Inputs
    watch-list   what the organisation runs (id, product, oldest/newest version)
    alias table  how KEV and NVD name each watch-list row (one or more rules per row)
    KEV JSON     the catalogue (file or URL)
    NVD          affected version ranges per CVE (stage 2, cached)

Stage 1 (always): product matching.
    A KEV entry matches a row when one of the row's alias rules matches the KEV
    vendor, product and (if given) description text. KEV has no versions, so the
    stage-1 state is "product_match".
Stage 2 (--nvd): version check against NVD ranges. States, per (CVE, row) pair:
    confirmed             an observed version lies in an affected range
    possible_between      neither the oldest nor the newest observed version is affected,
                          but an affected range lies between them
    not_affected          the oldest and newest observed versions lie outside all affected ranges
    not_listed_in_nvd     NVD lists affected ranges, but not for this product, or (with
                          branch_depth) not for the release(s) observed
    possible_no_version_data  NVD has no usable ranges, or the row has no version
    manual_review         the rule has nvd_check=no (NVD data not usable for this row; see alias note)
    nvd_unavailable       NVD record not fetched

Alert unit
    The alert is a unique CVE that matches at least one watch-list row; the rows it
    touches are recorded with it. (CVE, row) pairs are kept as a secondary count.
    Per CVE, the reported state is the most severe state across its rows.

Alias rule columns
    vendor_regex, product_regex, text_regex   matched against KEV (case-insensitive)
    cpe_vendor, cpe_product                   select the row's NVD ranges
    nvd_check     yes/no   no = skip the NVD comparison, go to manual review
    branch_depth  integer  only where NVD lists every release as a separate product
                           (Windows: 3). An NVD range with no lower bound then starts at
                           the release of its upper bound, e.g. "< 10.0.26100.7392" means
                           "10.0.26100.0 to 10.0.26100.7392", not "everything below".

Usage
    python kev_backtest.py --watchlist watchlist_pir1.csv --aliases aliases_v4.csv \
        --kev KEV.json --months 12 --as-of 2026-12-03 --nvd

Record in the evidence log: the KEV sha256 and catalogue version (printed), the command
line, the as-of date and the alias table.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import date, datetime, timedelta

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"

STATES = ("confirmed", "possible_between", "manual_review", "possible_no_version_data",
          "nvd_unavailable", "not_listed_in_nvd", "not_affected")   # most to least severe
SEVERITY = {s: i for i, s in enumerate(STATES)}


# ----------------------------------------------------------------------------- IO
def load_bytes(src):
    if src.startswith(("http://", "https://")):
        req = urllib.request.Request(src, headers={"User-Agent": "pir1-backtest/4.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    with open(src, "rb") as f:
        return f.read()


def norm(h):
    return re.sub(r"[^a-z0-9]+", "_", h.strip().lower()).strip("_")


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        sample = f.read(4096)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        rd = csv.DictReader(f, dialect=dialect)
        return [{norm(k): (v or "").strip() for k, v in r.items() if k} for r in rd]


def load_watchlist(path):
    """Keep software/OS/appliance rows that serve PIR 1. Domains and IPs are ignored."""
    rows = []
    for r in read_csv(path):
        rid = r.get("id", "")
        if not rid or rid.startswith("#"):
            continue
        typ = r.get("type", "").lower().replace(" ", "_")
        if typ in ("domain", "ip_range", "ip"):
            continue
        if r.get("pir_1", "yes").upper() == "NO":
            continue
        hurt = (r.get("hurt_most_flag") or r.get("hurt_most") or "").upper() == "YES"
        rows.append({
            "id": rid,
            "watch": r.get("watch_string", ""),
            "vmin": parse_version(r.get("version_min")),
            "vmax": parse_version(r.get("version_max")),
            "hurt": hurt,
        })
    return rows


def load_aliases(path):
    out = defaultdict(list)
    for r in read_csv(path):
        rid = r.get("id", "")
        if not rid or rid.startswith("#"):
            continue

        def rx(name):
            v = r.get(name, "")
            return re.compile(v, re.I) if v else None

        bd = r.get("branch_depth", "")
        out[rid].append({
            "vendor": rx("vendor_regex"),
            "product": rx("product_regex"),
            "text": rx("text_regex"),
            "cpe_vendor": rx("cpe_vendor"),
            "cpe_product": rx("cpe_product"),
            "nvd_check": (r.get("nvd_check", "") or "yes").strip().lower() != "no",
            "branch_depth": int(bd) if bd.isdigit() and int(bd) > 0 else 0,
        })
    return out


# ------------------------------------------------------------------- versions
def parse_version(s):
    nums = re.findall(r"\d+", s or "")
    return tuple(int(n) for n in nums) if nums else None


def vstr(v):
    return ".".join(map(str, v)) if v else "-"


def vcmp(a, b):
    n = max(len(a), len(b))
    a2, b2 = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a2 > b2) - (a2 < b2)


def in_interval(v, iv):
    if iv["lo"] is not None:
        c = vcmp(v, iv["lo"])
        if c < 0 or (c == 0 and not iv["lo_inc"]):
            return False
    if iv["hi"] is not None:
        c = vcmp(v, iv["hi"])
        if c > 0 or (c == 0 and not iv["hi_inc"]):
            return False
    return True


def overlaps(iv, vmin, vmax):
    if iv["lo"] is not None:
        c = vcmp(iv["lo"], vmax)
        if c > 0 or (c == 0 and not iv["lo_inc"]):
            return False
    if iv["hi"] is not None:
        c = vcmp(iv["hi"], vmin)
        if c < 0 or (c == 0 and not iv["hi_inc"]):
            return False
    return True


def nvd_intervals(nvd):
    out = []
    for v in nvd.get("vulnerabilities", []):
        for conf in v.get("cve", {}).get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if not m.get("vulnerable"):
                        continue
                    parts = m.get("criteria", "").split(":")
                    if len(parts) < 6:
                        continue
                    vendor, product, ver = parts[3], parts[4], parts[5]
                    iv = {"vendor": vendor, "product": product,
                          "lo": None, "lo_inc": True, "hi": None, "hi_inc": True}
                    if "versionStartIncluding" in m:
                        iv["lo"], iv["lo_inc"] = parse_version(m["versionStartIncluding"]), True
                    if "versionStartExcluding" in m:
                        iv["lo"], iv["lo_inc"] = parse_version(m["versionStartExcluding"]), False
                    if "versionEndIncluding" in m:
                        iv["hi"], iv["hi_inc"] = parse_version(m["versionEndIncluding"]), True
                    if "versionEndExcluding" in m:
                        iv["hi"], iv["hi_inc"] = parse_version(m["versionEndExcluding"]), False
                    if ver not in ("*", "-"):          # an exact version
                        pv = parse_version(ver)
                        if pv is None:
                            continue                    # e.g. "xp": not comparable, never treat as unbounded
                        iv["lo"] = iv["hi"] = pv
                        iv["lo_inc"] = iv["hi_inc"] = True
                    elif ver == "-":
                        continue                        # "not applicable": unusable
                    out.append(iv)
    return out


def nvd_products(nvd):
    """Every (vendor, product) NVD marks vulnerable, including entries without usable versions."""
    out = set()
    for v in nvd.get("vulnerabilities", []):
        for conf in v.get("cve", {}).get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    parts = m.get("criteria", "").split(":")
                    if m.get("vulnerable") and len(parts) >= 5:
                        out.add((parts[3], parts[4]))
    return out


def cpe_ok(rule, iv):
    return ((rule["cpe_vendor"] is None or rule["cpe_vendor"].search(iv["vendor"])) and
            (rule["cpe_product"] is None or rule["cpe_product"].search(iv["product"])))


def release(v, n):
    return tuple(v[:n]) + (0,) * max(0, n - len(v)) if (v and n) else None


def apply_branch(iv, n):
    """With branch_depth n, a range without lower bound starts at the release of its upper bound."""
    if not n or iv["lo"] is not None or iv["hi"] is None:
        return iv
    iv = dict(iv)
    iv["lo"], iv["lo_inc"] = release(iv["hi"], n), True
    return iv


def classify(row, intervals, rules, matched, products=None):
    """Return (state, detail). rules = all alias rules of the row; matched = the rule that matched KEV;
    products = every (vendor, product) the NVD record marks vulnerable."""
    if not matched["nvd_check"]:
        return "manual_review", "nvd_check=no: resolve from vendor advisories (reason in the alias note)"
    products = products if products is not None else {(iv["vendor"], iv["product"]) for iv in intervals}
    if not products:
        return "possible_no_version_data", "NVD record lists no affected products (not yet analysed?)"
    if not any(cpe_ok(r, {"vendor": v, "product": p}) for r in rules for v, p in products):
        listed = sorted({p for _, p in products})
        more = f" (+{len(listed) - 5} more)" if len(listed) > 5 else ""
        return "not_listed_in_nvd", "NVD lists other products only: " + ", ".join(listed[:5]) + more
    ivs = [iv for iv in intervals if any(cpe_ok(r, iv) for r in rules)]
    if not ivs:
        return "possible_no_version_data", "product listed in NVD, but without usable version ranges"
    n = matched["branch_depth"]
    ivs = [apply_branch(iv, n) for iv in ivs]

    if row["vmin"] is None or row["vmax"] is None:
        return "possible_no_version_data", "row has no observed version"
    obs = [row["vmin"]] if row["vmin"] == row["vmax"] else [row["vmin"], row["vmax"]]

    hit = [(v, iv) for v in obs for iv in ivs if in_interval(v, iv)]
    if hit:
        vs = sorted({v for v, _ in hit})
        fixes = sorted({(vstr(iv["hi"]), "<=" if iv["hi_inc"] else "<") for _, iv in hit if iv["hi"]})
        fix_txt = "; ranges end " + ", ".join(f"{op}{h}" for h, op in fixes[:3]) if fixes else "; no upper bound"
        ends = [name for name, v in (("oldest", row["vmin"]), ("newest", row["vmax"])) if v in vs]
        which = "oldest and newest" if len(ends) == 2 or row["vmin"] == row["vmax"] else ends[0]
        return "confirmed", f"affected at {which} observed version{fix_txt}"

    if row["vmin"] != row["vmax"]:
        between = [iv for iv in ivs if overlaps(iv, row["vmin"], row["vmax"])]
        if between:
            if n:
                rel = sorted({release(iv["hi"] or iv["lo"], n) for iv in between})
                listed = {release(iv["hi"] or iv["lo"], n) for iv in ivs if (iv["hi"] or iv["lo"])}
                def why(r):
                    if all(vcmp(r, x) < 0 for x in listed):
                        return "older than every listed release: may be out of servicing"
                    if all(vcmp(r, x) > 0 for x in listed):
                        return "newer than every listed release"
                    return "not listed"
                note = "".join(f"; observed release {vstr(release(v, n))} not listed ({why(release(v, n))})"
                               for v in (row["vmin"], row["vmax"]) if release(v, n) not in listed)
                return "possible_between", ("affected releases between oldest and newest: "
                                            + ", ".join(vstr(r) for r in rel[:5]) + note
                                            + ". Check which builds are installed")
            return "possible_between", "an affected range lies between the oldest and newest version"

    if n:                                            # was each observed release listed at all?
        listed = {release(iv["hi"] or iv["lo"], n) for iv in ivs if (iv["hi"] or iv["lo"])}
        unlisted = sorted({release(v, n) for v in obs if release(v, n) not in listed})
        if unlisted and len(unlisted) == len({release(v, n) for v in obs}):
            return "not_listed_in_nvd", ("observed release(s) not listed: " + ", ".join(vstr(r) for r in unlisted)
                                         + "; listed: " + ", ".join(vstr(r) for r in sorted(listed)[:5])
                                         + " (unlisted older releases may be out of servicing)")
        if unlisted:
            return "not_affected", ("listed releases are patched; not listed: "
                                    + ", ".join(vstr(r) for r in unlisted)
                                    + " (unlisted older releases may be out of servicing)")
    return "not_affected", "oldest and newest observed versions outside all affected ranges"


def nvd_get(cve, cache, key, fetch, delay):
    if cve in cache:
        return cache[cve]
    if not fetch:
        return None
    headers = {"User-Agent": "pir1-backtest/4.0"}
    if key:
        headers["apiKey"] = key
    try:
        req = urllib.request.Request(NVD_URL.format(cve), headers=headers)
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
    except Exception as e:                           # noqa: BLE001
        print(f"  ! NVD fetch failed for {cve}: {e}", file=sys.stderr)
        return None
    cache[cve] = data
    time.sleep(delay)
    return data


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--watchlist", required=True)
    ap.add_argument("--aliases", required=True)
    ap.add_argument("--kev", default=KEV_URL, help="path or URL of the KEV JSON (default: CISA URL)")
    ap.add_argument("--months", type=int, default=12, help="backtest window in months")
    ap.add_argument("--as-of", default=date.today().isoformat(), help="YYYY-MM-DD, end of window")
    ap.add_argument("--nvd", action="store_true", help="stage 2: version check via NVD")
    ap.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"))
    ap.add_argument("--nvd-cache", default="nvd_cache.json")
    ap.add_argument("--no-fetch", action="store_true", help="use only the NVD cache, no network")
    ap.add_argument("--out-prefix", default="backtest")
    a = ap.parse_args()

    raw = load_bytes(a.kev)
    kev = json.loads(raw)
    entries = kev.get("vulnerabilities", [])
    as_of = datetime.strptime(a.as_of, "%Y-%m-%d").date()
    cutoff = as_of - timedelta(days=round(a.months * 30.44))

    rows = load_watchlist(a.watchlist)
    aliases = load_aliases(a.aliases)
    by_id = {r["id"]: r for r in rows}
    missing = [r["id"] for r in rows if r["id"] not in aliases]

    lines = []

    def out(s=""):
        print(s)
        lines.append(s)

    out("PIR 1 KEV BACKTEST (script version 4)")
    out(f"KEV source        : {a.kev}")
    out(f"KEV sha256        : {hashlib.sha256(raw).hexdigest()}")
    out(f"KEV catalogue     : version {kev.get('catalogVersion')}, released {kev.get('dateReleased')}, "
        f"count {kev.get('count')}")
    out(f"Window            : {cutoff} to {as_of} ({a.months} months, by dateAdded)")
    out(f"Watch-list rows   : {len(rows)} (PIR 1, software/OS/appliance)")
    if missing:
        out(f"WARNING no alias line for: {', '.join(missing)}")
    out()

    pairs = []                                    # window pairs
    alltime = defaultdict(set)                    # row -> CVEs, all history
    window_cves = defaultdict(set)
    near = defaultdict(list)                      # row -> near-miss entries in window
    in_window = 0

    for e in entries:
        try:
            added = datetime.strptime(e.get("dateAdded", ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        in_win = cutoff <= added <= as_of
        if in_win:
            in_window += 1
        text = f"{e.get('vulnerabilityName', '')} {e.get('shortDescription', '')}"
        for rid, alist in aliases.items():
            if rid not in by_id:
                continue
            matched_alias, vendor_hit = None, False
            for al in alist:
                v_ok = al["vendor"] is None or al["vendor"].search(e.get("vendorProject", ""))
                if not v_ok:
                    continue
                vendor_hit = True
                p_ok = al["product"] is None or al["product"].search(e.get("product", ""))
                t_ok = al["text"] is None or al["text"].search(text)
                if p_ok and t_ok:
                    matched_alias = al
                    break
            if matched_alias:
                alltime[rid].add(e["cveID"])
                if in_win:
                    window_cves[rid].add(e["cveID"])
                    pairs.append({"entry": e, "row": by_id[rid], "alias": matched_alias})
            elif vendor_hit and in_win:
                near[rid].append(f"{e['cveID']} | {e.get('vendorProject')} | {e.get('product')}")

    unique_cves = {p["entry"]["cveID"] for p in pairs}
    out("FUNNEL")
    out(f"  KEV entries, all history           : {len(entries)}")
    out(f"  KEV entries added in window        : {in_window}")
    out(f"  ... matching >=1 watch-list row    : {len(unique_cves)}   (unique CVEs = alerts)")
    out(f"  ... (CVE, row) pairs               : {len(pairs)}   (secondary count)")

    # ---- stage 2
    state_of, detail_of = {}, {}
    if a.nvd:
        cache = {}
        if os.path.exists(a.nvd_cache):
            with open(a.nvd_cache, encoding="utf-8") as f:
                cache = json.load(f)
        delay = 0.7 if a.nvd_key else 6.5
        todo = [c for c in sorted(unique_cves) if c not in cache]
        if todo and not a.no_fetch:
            eta = round(len(todo) * delay / 60, 1)
            print(f"  fetching {len(todo)} NVD records (about {eta} min) ...", file=sys.stderr)
        for i, c in enumerate(sorted(unique_cves), 1):
            nvd_get(c, cache, a.nvd_key, not a.no_fetch, delay)
            if i % 10 == 0:
                with open(a.nvd_cache, "w", encoding="utf-8") as f:
                    json.dump(cache, f)
        with open(a.nvd_cache, "w", encoding="utf-8") as f:
            json.dump(cache, f)
        for p in pairs:
            c, rid = p["entry"]["cveID"], p["row"]["id"]
            nvd = cache.get(c)
            if nvd is None:
                st, det = "nvd_unavailable", "NVD record not available"
            else:
                st, det = classify(p["row"], nvd_intervals(nvd), aliases[rid], p["alias"], nvd_products(nvd))
            state_of[(c, rid)], detail_of[(c, rid)] = st, det
        per_pair = defaultdict(int)
        for st in state_of.values():
            per_pair[st] += 1
        rollup = {}
        for (c, _), st in state_of.items():
            if c not in rollup or SEVERITY[st] < SEVERITY[rollup[c]]:
                rollup[c] = st
        per_cve = defaultdict(int)
        for st in rollup.values():
            per_cve[st] += 1
        out("  version check (NVD)                  per CVE   per pair")
        for st in STATES:
            out(f"      {st:30s}: {per_cve.get(st, 0):5d}   {per_pair.get(st, 0):6d}")
        out("      (per CVE = most severe state across the rows the CVE touches)")
    else:
        out("  version check                      : not run (add --nvd)")
    out("  logged decision                    : counted during live monitoring, not in the backtest")
    out()

    # ---- per row
    out("PER ROW  (window = unique CVEs in window; all = unique CVEs in all KEV history;")
    out("          near-miss = window entries where the vendor matched but the product did not)")
    out(f"  {'ID':5s} {'watch string':36s} {'hurt':5s} {'window':>6s} {'all':>5s} {'near-miss':>9s}")
    for r in rows:
        out(f"  {r['id']:5s} {r['watch'][:36]:36s} {'YES' if r['hurt'] else '-':5s} "
            f"{len(window_cves[r['id']]):6d} {len(alltime[r['id']]):5d} {len(near[r['id']]):9d}")
    out()
    zero_all = [r["id"] for r in rows if not alltime[r["id"]]]
    out("ROWS WITH NO KEV MATCH EVER (alias wrong, or product never in KEV): " + (", ".join(zero_all) or "none"))
    zero_hm = [r["id"] for r in rows if r["hurt"] and not window_cves[r["id"]]]
    out("HURT-MOST ROWS WITH NO MATCH IN WINDOW: " + (", ".join(zero_hm) or "none"))
    out()
    out("NEAR-MISSES IN WINDOW (vendor matched, product did not; review for the alias table)")
    any_near = False
    for r in rows:
        if near[r["id"]]:
            any_near = True
            out(f"  {r['id']} {r['watch']}")
            for s in near[r["id"]][:15]:
                out(f"      {s}")
            if len(near[r["id"]]) > 15:
                out(f"      ... and {len(near[r['id']]) - 15} more")
    if not any_near:
        out("  none")

    # ---- files
    def ssl_hint(e):
        desc = f"{e.get('vulnerabilityName', '')} {e.get('shortDescription', '')}".lower()
        return "yes" if ("ssl" in desc and "vpn" in desc) else ""

    with open(f"{a.out_prefix}_pairs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cve", "date_added", "kev_vendor", "kev_product", "kev_name", "row_id", "watch_string",
                    "hurt_most", "version_state", "detail", "ssl_vpn_hint", "ransomware_use"])
        for p in sorted(pairs, key=lambda x: (x["row"]["id"], x["entry"]["dateAdded"])):
            e, r = p["entry"], p["row"]
            k = (e["cveID"], r["id"])
            w.writerow([e["cveID"], e["dateAdded"], e.get("vendorProject"), e.get("product"),
                        e.get("vulnerabilityName"), r["id"], r["watch"], "YES" if r["hurt"] else "",
                        state_of.get(k, "product_match"), detail_of.get(k, ""),
                        ssl_hint(e), e.get("knownRansomwareCampaignUse", "")])

    by_cve = defaultdict(list)
    for p in pairs:
        by_cve[p["entry"]["cveID"]].append(p)
    with open(f"{a.out_prefix}_cves.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cve", "date_added", "kev_vendor", "kev_product", "kev_name", "rows", "hurt_most",
                    "state", "row_states", "ransomware_use"])
        for c, ps in sorted(by_cve.items(), key=lambda kv: (kv[1][0]["entry"]["dateAdded"], kv[0])):
            e = ps[0]["entry"]
            rids = [p["row"]["id"] for p in ps]
            sts = [state_of.get((c, rid), "product_match") for rid in rids]
            top = min(sts, key=lambda s: SEVERITY.get(s, 99))
            w.writerow([c, e["dateAdded"], e.get("vendorProject"), e.get("product"), e.get("vulnerabilityName"),
                        "+".join(rids), "YES" if any(p["row"]["hurt"] for p in ps) else "", top,
                        "; ".join(f"{rid}:{s}" for rid, s in zip(rids, sts)),
                        e.get("knownRansomwareCampaignUse", "")])

    with open(f"{a.out_prefix}_summary.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nWrote {a.out_prefix}_pairs.csv, {a.out_prefix}_cves.csv and {a.out_prefix}_summary.txt",
          file=sys.stderr)


if __name__ == "__main__":
    main()