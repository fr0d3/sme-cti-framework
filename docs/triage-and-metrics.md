# Triage, routing and metrics

## Routing taxonomy

`taxonomy/sme-cti/machinetag.json` is a MISP taxonomy with four groups of tags. A fixed vocabulary keeps the counts clean, and because each group is exclusive, an alert can never carry two decisions.

| Group | Values | Set by |
|---|---|---|
| `pir` | 1, 2, 3, 4, 5 | the daily script (PIR 1, 3) or the analyst (PIR 2, 4, 5) |
| `route` | internal, vendor | the daily script or the analyst |
| `state` | the PIR 1 matcher's result: confirmed, possible_between, manual_review, not_listed_in_nvd, possible_no_version_data, not_affected | the daily script |
| `decision` | patch-now, mitigate, force-reset, block, vendor-contacted, register-updated, normal-cycle, accept, dismissed | the analyst, at triage |

Tags look like `sme-cti:decision="patch-now"`.

**Install:** copy the `sme-cti` folder into MISP's taxonomies folder (`/var/www/MISP/app/files/taxonomies/`), then in MISP choose Taxonomies > Update taxonomies, and enable the taxonomy and all its tags. If you rename the namespace, change it in the JSON file, the folder name and the daily script's settings before the first event is created.

## Decisions

| Decision | Relevant | Actionable | Meaning |
|---|---|---|---|
| `patch-now` | yes | yes | Patch or mitigate now |
| `mitigate` | yes | yes | Compensating control applied |
| `force-reset` | yes | yes | Credential reset or MFA review |
| `block` | yes | yes | Indicator blocked or incident investigated |
| `vendor-contacted` | yes | yes | Vendor contacted for assurance |
| `register-updated` | yes | yes | Vendor risk register updated |
| `normal-cycle` | yes | no | True match, handled in the normal patch cycle |
| `accept` | yes | no | True match, risk accepted |
| `dismissed` | no | no | Not a true match after checking |

## Metrics

Fix these definitions before monitoring starts.

- **Alerts:** events per PIR. PIR 1 counts one per CVE, PIR 3 one per watch-list row, PIR 2, 4 and 5 one per finding.
- **Signal-to-noise** = relevant alerts / all alerts.
- **Actionability** = actionable alerts / all alerts.
- **Effort per alert** = minutes for checking plus minutes for deciding. Set-up is a one-off cost and the weekly check a weekly cost, so neither is counted per alert.
- **Path split:** relevant alerts on the internal path versus the vendor path.

Report counts first, then ratios. With small numbers, give exact 95 % confidence intervals (Clopper-Pearson).

## Logs

Fill in the logs at the time, not afterwards, and use row and register IDs only.

| Template | One line per | Main columns |
|---|---|---|
| `templates/triage_log.csv` | triaged alert | date, event, PIR, decision, minutes for checking and deciding, action taken |
| `templates/weekly_checks.csv` | weekly check, also when nothing is found | date, check, scope (register IDs), result, minutes |

The daily script writes its own log, `runs/daily_log.csv`, with one line per run.
