# Runbook

This runbook takes one IT person through setting up and running the framework. It follows the order of the work: decide what you need to know, build the watch-list and the vendor register, set up the platform and the daily run, freeze, and then operate. Values you supply yourself are written as `<...>`.

The routine is designed to take about 10 minutes a day plus a weekly vendor check. The accompanying report gives the time it actually took in the reference deployment.

## 1. Before you start

- **A host for MISP** that stays on. A laptop VM works for a trial but misses runs when the laptop sleeps.
- **Python 3 with PyMISP** on the machine that runs the daily script (`pip install -r requirements.txt`).
- **Organisation accounts**, not personal ones, for every source that needs a key: an abuse.ch Auth-Key for ThreatFox and a breach-notification service for your domains.
- **An owner by role** (for example "IT lead") for the platform, the keys and the logs.
- **A decision owner** who decides on patching and vendor contact. The operator proposes, the decision owner decides.

## 2. Define the PIRs

Go through `templates/pirs.csv` with the decision owner. Keep, reword, cut or rank the five default PIRs and write down the result with the date. Decide the PIRs **before** choosing sources, so the sources follow the questions.

## 3. Build the watch-list

Fill in `templates/watchlist.csv`. A row only goes on the list if a source can match it and a hit would lead to a decision.

- **Domains:** the domains your organisation uses for mail and its website.
- **Public IP addresses:** only addresses the organisation itself owns.
- **Software and devices:** vendor, product and the oldest and newest installed version, taken from your device-management system or IT partner.
- **Hurt-most flag:** ask the decision owner which assets would hurt most if compromised.

Copy the software and device rows into `templates/watchlist_pir1.csv`, the format the PIR 1 matcher reads.

## 4. Build the vendor register

Fill in `templates/vendor_register.csv` and follow `docs/vendor-tiering.md`. Include a vendor when it holds your data, has access to your systems or supports a critical process. Score criticality (C) and sensitivity (S) on the 1–5 scales, apply the tier rule and agree the result with the decision owner. Tier 1 and 2 vendors get the weekly check.

## 5. Set up the platform

1. **Install MISP** with the official install script and check that its background workers run.
2. **Load the routing taxonomy** from `taxonomy/sme-cti/` (steps in `docs/triage-and-metrics.md`).
3. **Create the PIR 3 watch-list event.** Add every domain and IP row of the watch-list, visible to your organisation only, with the IDS flag off and the event left unpublished. Note its event ID for the daily script.
4. **Add the feeds** listed in `templates/feed_sheet.csv`, cached but not imported. Check each one with a positive control (`docs/feeds.md`).
5. **Set up breach notifications** for your domains (PIR 2). Each domain must be verified before notifications start.

## 6. Set up PIR 1 matching and the daily run

1. **Write the alias table** (`templates/aliases.csv`) with the procedure in `docs/alias-procedure.md`.
2. **Run a 12-month look-back** of the matcher (`docs/scripts.md`). It shows how many alerts to expect and is your first evidence. Adjust the alias rules where needed and log each change.
3. **Configure the daily script.** Change only its ADOPTER SETTINGS block, run the tests, then a dry run and one test run.
4. **Schedule it daily.** The run waits for the feed refresh, which can take a few hours, so the machine and MISP must stay on. Start it without a console window, because closing the window stops the run.

## 7. Freeze

Before monitoring starts, record a SHA-256 hash of the watch-list, the alias table and both scripts, and set the files read-only. Log every later change with its date and reason. This keeps the measurements comparable over time.

## 8. Daily routine (about 10 minutes)

1. **Check the run.** The newest line in `runs/daily_log.csv` shows no error and no stale feed. If a run failed, start it again by hand.
2. **Triage each new event** in MISP:
   - check the match against the vendor advisory where the matcher could not decide,
   - add exactly one `decision` tag and set the analysis to Completed,
   - write one line in the triage log with the decision and the minutes spent.
3. **Route the alert.** Internal alerts go to the decision owner for action. Vendor findings update the vendor register.
4. **Breach notifications (PIR 2).** Record each one with the breach name, the domain row ID and the number of affected addresses, never the addresses themselves. If the service shows only a count, it cannot support a reset. Note it and agree with the decision owner whether a fuller service is needed.

Coding rule used in the reference deployment: an alert where the product matched but the installed version is not affected, or the CVE does not apply, is `dismissed`. One where the version cannot be determined from public data is `normal-cycle`. Agree your own rule before the first such alert.

## 9. Weekly routine

For each Tier 1 and 2 vendor, read its status, security-advisory and breach-disclosure pages and look for breach news (PIR 4). Check the advisories for the products it supplies (PIR 5). Reading only: never scan or probe a vendor's systems. Log every check in the weekly log, also when nothing is found.

Optional extensions, if there is time: search your own domains on the URLhaus and ThreatFox websites, check the advisories for watch-list rows that KEV never lists, and repeat the feed positive control.

## 10. Review (every few months)

- Review the PIRs and the watch-list with the decision owner.
- Re-score a vendor when it is onboarded or its service changes.
- Check each feed's access terms and address, and rotate the keys.

## 11. Data handling

- **Passive collection only.** Public feeds and look-ups of your own assets, no testing of third parties.
- **Keys are secrets.** The ThreatFox feed address contains the key. Keep keys in a password manager.
- **Confidentiality.** MISP events stay within your organisation and are never published. Reports use row and register IDs, never names or values.
- **Personal data.** For credential exposure, store breach names and counts only.

## Known issues

| What you see | Why | What to do |
|---|---|---|
| A default abuse.ch feed returns an error | The feeds now need an Auth-Key | Register for a key and use the personal feed address |
| PIR 1 alerts without version data | NVD analyses new CVEs some days after KEV lists them | Check the vendor advisory, or wait for the next run |
| A run stops during the feed wait and leaves no line in the daily log | The console window was closed or the process was ended | Start the task without a console window and check the log every day |
| A feed looks refreshed but hits are missing | Some downloads failed during the refresh | Repeat the positive control |
| A breach notification gives only a number | The free tier does not show which addresses are affected | Record the count and decide with the decision owner |
