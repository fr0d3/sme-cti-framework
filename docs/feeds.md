# Feeds

`templates/feed_sheet.csv` lists every source the framework uses or considered, with its format, parsing rule, key, positive control and the reason it was or was not adopted. This page gives the rules behind it.

Feed addresses, formats and access terms change. Check each feed against the provider's current documentation before you deploy, and note the date.

## Rules

- **Cache, do not import.** PIR 3 only asks whether your own values appear in a feed. With caching on and import off, MISP answers that by comparing the cache with the PIR 3 watch-list event, without storing whole feeds.
- **Choose a format that can match your values.** MISP matches exact values. Feeds of full web addresses never equal a bare domain or IP address, and MISP splits `IP|port` values only in MISP-format feeds.
- **Keys belong to the organisation.** Free feeds increasingly need an account and a key. Register with an organisation account.

## Adding a feed

1. Add the feed with caching on and import off.
2. Compare the record count in the preview with the provider's own count. A higher count usually means a column was read wrongly.
3. Let the first cache job finish. A large feed can take hours.
4. **Positive control.** Put a value copied from the feed preview into a temporary event (organisation only, IDS flag off) and check that it shows a feed hit. Delete the event afterwards.
5. Note the feed, the date and the result in the set-up log.

A feed can look refreshed even when some downloads failed. Only a positive control shows that the cache really works, so repeat it from time to time.

## Breach notifications (PIR 2)

- Use a breach-notification service that monitors domains you have verified, with notifications sent to an organisation mailbox. The reference deployment used the free tier of Have I Been Pwned. Check its current terms.
- Record each notification with the breach name, the domain row ID and the **number** of affected addresses. Never store the addresses.
- Domains that are not verified are a gap in coverage. Report them as "n of N domains monitored".
- A free tier may show only how many addresses are affected, not which ones. Such a count signals exposure but cannot support a reset.

## Not adopted

| Source | Reason |
|---|---|
| URLhaus as a MISP feed | It lists full web addresses, which never equal a bare domain or IP address |
| ThreatFox "recent" CSV | Covers only about 48 hours, and its combined IP and port values never match a bare IP address |
| ThreatFox Suricata export | The MISP version used could not fetch it |
| CIRCL OSINT feed | Answers none of the PIRs |
