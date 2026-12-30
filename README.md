# A lightweight CTI framework for SMEs

This repository holds the reusable parts of a cyber threat intelligence (CTI) framework for small and medium-sized organisations without a security function. It uses only free and open-source tools and brings internal threat monitoring and vendor risk together. Every alert goes either to internal action or to the vendor risk register.

The framework was designed and evaluated in a single case study, described in the accompanying technical report (MSc in Cyber Security, Aalborg University). The repository contains **templates, documentation and code only**. It holds no data from the case organisation. Example rows use reserved documentation values (`example.org`, `192.0.2.10`) or invented values and are marked EXAMPLE.

## How the framework works

1. **Five priority intelligence requirements (PIRs)** state what the organisation needs to know. Each PIR is tied to one decision and one response path.
2. **A watch-list** holds only what a source can match: domains, the organisation's own public IP addresses, and software and devices with their installed versions.
3. **A vendor register** sorts vendors into three tiers by impact. Tier 1 and 2 vendors are checked every week.
4. **MISP** holds the cached feeds, the PIR 3 watch-list event and one case record per alert.
5. **A daily script** refreshes the feeds, matches newly exploited vulnerabilities (CISA KEV and NVD) against the watch-list and creates the alerts.
6. **Triage** gives each alert one decision and routes it to internal action or to the vendor register.

| PIR | Question | Path | Source |
|---|---|---|---|
| 1 | Are vulnerabilities in our software or devices being exploited? | Internal | CISA KEV and NVD, matched by the daily script |
| 2 | Are credentials on our domains exposed? | Internal | Breach notifications for verified domains |
| 3 | Do our domains or IP addresses appear in malicious-activity feeds? | Internal | abuse.ch Feodo Tracker and ThreatFox, cached in MISP |
| 4 | Has a Tier 1–2 vendor reported a breach? | Vendor | Weekly manual check of public sources |
| 5 | Are exploited vulnerabilities present in products from Tier 1–2 vendors? | Vendor | Weekly manual check and PIR 1 alerts |

## Repository structure

```
README.md                 this overview
requirements.txt          Python dependency for the daily script (PyMISP)
docs/
  runbook.md              step-by-step set-up and the daily, weekly and review routines
  vendor-tiering.md       inclusion rule, C and S scales, tier rule and sensitivity check
  alias-procedure.md      how to write and freeze the alias table for the PIR 1 matcher
  feeds.md                feed rules, positive controls and breach notifications
  triage-and-metrics.md   routing taxonomy, decisions, metrics and logs
  scripts.md              look-back, daily run and counting rules
templates/                PIRs, watch-lists, vendor register, alias table, feed sheet and logs
taxonomy/sme-cti/         MISP taxonomy for PIR, route, match state and decision
scripts/                  PIR 1 matcher, daily script and offline tests
```

| Item | Location | Report |
|---|---|---|
| Operational runbook | `docs/runbook.md` | Ch. 5 |
| PIR and watch-list templates | `templates/pirs.csv`, `templates/watchlist.csv`, `templates/watchlist_pir1.csv` | Sec. 4.3 |
| Vendor register template | `templates/vendor_register.csv`, `docs/vendor-tiering.md` | Sec. 4.4 |
| Alias table and procedure | `templates/aliases.csv`, `templates/alias_changelog.md`, `docs/alias-procedure.md` | Sec. 5.3 |
| Routing taxonomy | `taxonomy/sme-cti/machinetag.json`, `docs/triage-and-metrics.md` | Sec. 4.6 |
| Feed configuration sheet | `templates/feed_sheet.csv`, `docs/feeds.md` | Sec. 5.2 |
| Scripts | `scripts/`, `docs/scripts.md` | Sec. 5.4 |
| Logging templates | `templates/triage_log.csv`, `templates/weekly_checks.csv` | Sec. 3.2 |

## Getting started

1. Read `docs/runbook.md` once from start to finish.
2. Confirm and rank the PIRs with the person who decides on patching and vendor contact.
3. Build and freeze the watch-list, the vendor register and the alias table.
4. Set up MISP with the taxonomy, the PIR 3 watch-list event and the feeds.
5. Run the tests, a look-back and a test run of the daily script, then schedule it.
6. Follow the daily and weekly routines and keep the logs.

## What stays inside your organisation

The watch-list contents, the vendor register, feed and API keys, MISP event IDs, the start date, and every alert, decision and log line. Keep them out of this repository (see `.gitignore`).

## Limits

- The framework detects and supports decisions. It does not block, respond to incidents or test vendors. All collection is passive.
- CISA KEV lists only exploited vulnerabilities and rarely covers specialised software, such as laboratory or OT systems.
- With only the oldest and newest installed version per watch-list row, versions in between can only be reported as "possible".
- Vendor-side evidence (PIR 4/5) depends on what vendors disclose publicly and is usually thin.
- A free breach-notification tier may show only how many addresses on a domain are affected. A count signals exposure but cannot support a password reset.
- Tool versions, feed URLs and access terms change. Check them before each deployment.
