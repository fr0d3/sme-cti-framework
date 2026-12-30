# Vendor register and tiering

The vendor register decides which vendors are checked every week (PIR 4 and 5). The tier says how much a vendor *could* hurt the organisation. What the weekly checks find is recorded in the register, but it does not change the tier.

Fill in `templates/vendor_register.csv`. Vendor names stay inside the organisation. Anything shared outside uses the register ID and a general description of the service.

## Product or organisation?

- A vendor's **product that you run yourself** is a watch-list row (PIR 1, internal action).
- The **vendor as an organisation** is a register entry. A breach goes to PIR 4, and an exploited vulnerability in a product the vendor supplies or manages goes to PIR 5.

## Inclusion rule

Include a vendor if at least one applies:

- **Data:** it holds the organisation's data.
- **Access:** it has access to the organisation's systems.
- **Process:** it supports a critical process.

Good sources are the identity provider's list of connected applications, a supplier list from finance, and a talk with the IT lead.

## Two scales (1–5)

| Score | C: business criticality | S: data and access sensitivity |
|---|---|---|
| 1 | No impact if unavailable for a week | Public data only |
| 2 | Inconvenience, a workaround exists | Internal, non-sensitive |
| 3 | Degraded operations within days | Business-confidential |
| 4 | A key process stops within a day | Personal data (GDPR) or confidential IP |
| 5 | Core operations stop, no substitute | Special-category data, core IP, or privileged access into the organisation |

## Tier rule (no weights, no arithmetic)

- **Tier 1:** C = 5 or S = 5, or both C and S are 4 or higher.
- **Tier 2:** not Tier 1, and C or S is 3 or higher.
- **Tier 3:** both C and S are 2 or lower.

## Scoring conventions

1. Score the vendor as an organisation, not its product. C is what you lose if the vendor's service is unavailable for a week. S is the data the vendor itself stores, or the access into your systems that it controls.
2. Staff account data alone (names, work e-mail addresses) does not raise S to 4.
3. If a fact is unknown, score the worse option and mark it as unconfirmed.
4. Write a one-line reason for every score and agree the result with the decision owner.

## Sensitivity check

Run the tier rule again with stricter and looser thresholds and count how many vendors change tier:

| Variant | Tier 1 | Tier 2 |
|---|---|---|
| Base | C or S = 5, or both ≥ 4 | C or S ≥ 3 |
| Stricter | C or S = 5 | C or S ≥ 4 |
| Looser | C or S ≥ 4, or both ≥ 3 | C or S ≥ 2 |

Also note which vendors would change tier if a single score moved by one point. Vendors that keep their tier in every variant are the stable core. Tiers at the boundaries depend on the thresholds, so say so when you report them.

## Worked examples (hypothetical)

| Service | Criteria | C | S | Base | Stricter | Looser |
|---|---|---|---|---|---|---|
| Travel booking service (holds passport details) | Data | 1 | 4 | 2 | 2 | 1 |
| Public website hosting | Process | 2 | 2 | 3 | 3 | 2 |
| Cloud ERP system (finance and orders) | Data, Process | 5 | 4 | 1 | 1 | 1 |
