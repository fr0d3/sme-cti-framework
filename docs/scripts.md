# Scripts

| File | What it does |
|---|---|
| `scripts/kev_backtest.py` | The PIR 1 matcher (version 4). It matches CISA KEV against the watch-list through the alias table and then checks the installed versions against NVD's affected ranges. Standard library only. Identical to the frozen version used in the reference deployment. |
| `scripts/cti_daily.py` | The daily run (version 1.0.2). It refreshes the cached feeds, runs the matcher on the day's KEV catalogue and creates one MISP event per new PIR 1 CVE and per PIR 3 watch-list row with a feed hit. Needs PyMISP. |
| `scripts/tests/` | 17 offline tests for both scripts. No network, MISP or PyMISP needed. |

## Run the tests

From the `scripts` folder:

```
python -m unittest discover -s tests -v
```

## Look-back (once, before monitoring)

Run the matcher over the past 12 months to see how many alerts to expect and to tune the alias table:

```
python kev_backtest.py --watchlist watchlist_pir1.csv --aliases aliases.csv --months 12 --as-of <YYYY-MM-DD> --nvd --out-prefix backtest
```

Without `--kev`, the script downloads the current KEV catalogue. Without an NVD API key it waits a few seconds between NVD requests. Set `NVD_API_KEY` to speed it up. The outputs are a summary with the near-miss list, one line per alert, and one line per CVE and watch-list row.

## Daily run

1. Put `cti_daily.py`, `kev_backtest.py`, `watchlist_pir1.csv` and `aliases.csv` in one monitoring folder outside this repository.
2. Edit only the ADOPTER SETTINGS block at the top of `cti_daily.py`: the taxonomy namespace, the start date (first day of monitoring), the event ID of the PIR 3 watch-list event and the file names. The script will not run until the start date and the event ID are set.
3. Set the environment variables `MISP_URL` (use `https`), `MISP_KEY` (API key of a user who can see feed hits), `MISP_VERIFY` and, optionally, `NVD_API_KEY`.
4. Test with `python cti_daily.py --dry-run` (writes nothing to MISP) and then `python cti_daily.py --test` (creates events marked TEST, which you delete afterwards).
5. Schedule `python cti_daily.py --feed-timeout 240` once a day, with a time limit of about five hours and "run as soon as possible after a missed start". On Windows, start it with `pythonw.exe` so no console window can be closed by accident.

The monitoring folder then holds `runs/daily_log.csv` (one line per run), one folder per day with that day's inputs and outputs, and your `triage/` logs.

## Counting rules

These rules are built into the daily script, so they do not depend on judgement.

| PIR | An alert is | Created |
|---|---|---|
| 1 | a CVE added to KEV on or after the start date that matches at least one watch-list row | once, on the first day it appears |
| 3 | a watch-list row with at least one feed hit | once per row |
| 2, 4, 5 | one finding (a breach notification, a vendor breach, an exploited vulnerability in a vendor product) | by hand: PIR 2 when a notification arrives, PIR 4 and 5 at the weekly check |

- The matcher looks back about one month on every run, so an entry missed because a run failed is still picked up, and each CVE is counted once.
- KEV entries added between the end of the look-back and the start date are checked once by hand and reported separately, not as alerts.
- The script never changes its inputs, never edits or deletes MISP events, never publishes anything and never writes watch-list values into its logs.
