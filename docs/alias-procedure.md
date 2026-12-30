# Alias table and procedure

The PIR 1 matcher reads two files:

- the **watch-list** (`watchlist_pir1.csv`): what the organisation runs. It is organisation-specific and confidential.
- the **alias table** (`aliases.csv`): how CISA KEV and NVD name each watch-list row. It can be reused by other organisations that run the same products.

`templates/aliases.csv` holds example rules for widely used products (Windows, Chrome, Edge, Acrobat Reader, macOS) that match the example rows in `templates/watchlist_pir1.csv`. Check every rule against your own products before you use it.

## Columns

| Column | Meaning |
|---|---|
| `id` | Watch-list row ID. A row can have several rules, and one matching rule is enough. |
| `vendor_regex`, `product_regex`, `text_regex` | Patterns (case-insensitive) matched against KEV's vendor, product, and name with description. An empty field always matches. |
| `cpe_vendor`, `cpe_product` | Patterns that select the row's affected version ranges in the NVD record. |
| `nvd_check` | `yes`, or `no` when NVD gives no versions you can compare with your inventory. `no` sends every match to manual review. |
| `branch_depth` | Only for products NVD lists per release, such as Windows (`3`). It stops older releases from being reported as affected by mistake. |
| `note` | The reason for the rule. |

## Procedure (for each watch-list row)

1. Search the KEV catalogue for the vendor and product names and write a first rule.
2. Run the matcher and review the near-miss list (entries where the vendor matched but the product did not).
3. Decide each borderline case and write down the reason in `note`.
4. Set `nvd_check = no` where NVD gives no usable versions.
5. Set `branch_depth` for products that NVD lists per release.
6. Log every change in `templates/alias_changelog.md`, then freeze the table before you measure.

## Points to decide

- **Umbrella entries.** KEV files some entries under "Multiple Products". Count them only when the text names your product, or names no product at all.
- **Components with their own names.** KEV may list an operating-system component under its own name (for example .NET Framework). Add a rule for each component you want to count.
- **Shared engines.** Decide whether a flaw in a shared engine counts for every product that uses it (for example Chromium flaws for Edge) and record the decision.
- **Products KEV never lists.** If a row never matches anything in the whole catalogue, either the rule is wrong or KEV does not cover the product. Specialised software is often in the second group.
