# sbomcheck

Audit the licenses in your software bill of materials (SBOM) against **your own** policy, and catch the SBOM hygiene problems that make the audit unreliable.

[![CI](https://github.com/nikbhtt/sbomcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/sbomcheck/actions/workflows/ci.yml)

## The problem

Most teams can now produce an SBOM (Syft, cdxgen, `cyclonedx-py`, GitHub's dependency graph export). Fewer can answer the questions a customer, an acquirer or their own legal team asks next:

- Do we ship anything under a license we are not allowed to use **for the way we distribute this product**? AGPL in a hosted service and GPL in a desktop app shipped to customers are different problems.
- Which packages have no license recorded at all, or a free-text name nobody mapped?
- Which exceptions did legal approve, and which of those have expired?
- Is the SBOM itself good enough: versions present, package URLs present, no three copies of the same library?

## What sbomcheck does

It reads **CycloneDX JSON** (including nested components) and **SPDX 2.x JSON**, and for every package:

1. Normalises the license: SPDX ids, deprecated ids (`GPL-2.0+` → `GPL-2.0-or-later`) and common free-text names (`MIT License`, `Apache License, Version 2.0`, `BSD`).
2. Parses the SPDX expression with `AND`, `OR`, `WITH` and parentheses. `OR` means you may choose, so the best option decides. `AND` means all apply, so the worst decides. A linking exception such as `Classpath-exception-2.0` makes GPL behave like weak copyleft.
3. Applies the policy for your **distribution model**:

   | Category | internal | saas | distributed |
   |---|---|---|---|
   | permissive (MIT, Apache-2.0, BSD, ISC, ...) | allow | allow | allow |
   | weak copyleft (LGPL, MPL, EPL) | allow | allow | review |
   | strong copyleft (GPL) | allow | review | deny |
   | network copyleft (AGPL, SSPL) | review | deny | deny |
   | source-available (BUSL, Elastic-2.0, ...) | review | review | deny |
   | unknown / LicenseRef | review | review | review |

   Explicit `allow`, `review` and `deny` lists override the categories, for example a commercial license the company has bought.
4. Applies **exceptions** with a required reason and an optional expiry date. Expired exceptions stop waiving the finding and are reported.
5. Reports hygiene problems: no license, unparseable expression, unknown license text, missing version, missing purl (optional), several versions of the same package, and SPDX packages whose declared and concluded licenses disagree.

Output is a text report, Markdown, JSON, and a third-party **attribution CSV** (package, version, license, purl) to start a NOTICE file. `--fail-on` makes it a CI gate.

## Quick start

```bash
pip install -e ".[dev]"

sbomcheck audit sbom.cdx.json --policy policy.yaml --md license-report.md --notice third-party.csv
sbomcheck audit sbom.spdx.json --distribution distributed --fail-on medium
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` gate failed, `2` unreadable SBOM or invalid policy.

A policy file:

```yaml
distribution: saas            # internal | saas | distributed
allow: [LicenseRef-Highcharts-Commercial]
review: [MPL-2.0]
deny: [WTFPL]
categories:                   # optional: override a whole category
  strong-copyleft: deny
exceptions:
  - package: pymupdf
    reason: Artifex commercial licence purchased (PO-2026-118)
    expires: 2027-06-30
require_version: true
require_purl: true
```

`--distribution` on the command line switches to that model's default category rules.

## Examples

Both example SBOMs are synthetic but use real package names and their real licenses.

**`examples/saas-app.cdx.json`**, a hosted invoice portal (18 packages, CycloneDX), with `examples/policy-saas.yaml`:

```text
sbomcheck: 18 packages (cyclonedx), policy for saas use
allowed 13  review 3  denied 1  no license 1
findings: high 1  medium 5  low 3  info 3

[HIGH  ] license-deny         mongodb-memory-server@9.1.6: MIT AND SSPL-1.0 is not allowed for saas use
[MEDIUM] license-review       ghostscript@0.7: GPL-3.0-or-later needs legal review for saas use
[MEDIUM] no-license           left-pad@1.3.0: no license information in the SBOM
[MEDIUM] exception-expired    mysql-connector-python@8.3.0: policy exception expired on 2026-11-30 ...
[LOW   ] duplicate-versions   lodash: 2 versions shipped: 4.17.15, 4.17.21
[INFO  ] exception-applied    pymupdf@1.23.8: review for LicenseRef-Artifex-Commercial waived: ...
...
```

`pymupdf` is `AGPL-3.0-only OR LicenseRef-Artifex-Commercial`: the commercial option is chosen and the recorded purchase waives the review.

**`examples/desktop-app.spdx.json`**, a desktop app shipped to customers (11 packages, SPDX), with `examples/policy-distributed.yaml`: PyQt5 (GPL-3.0) and a GPL readline wrapper are denied, `sqlcipher` has no license, LGPL `chardet` and a Classpath-exception GPL bridge need review. Run against the same SBOM with `--distribution internal`, there are no high findings.

CI runs both examples on every push and checks that both fail the gate.

## Design choices

- **The distribution model is part of the policy.** The same license can be fine for an internal tool and a blocker for a product you ship, so the defaults change with `distribution`.
- **`OR` picks the best option, `AND` the worst.** That matches how dual licensing works and keeps `MIT AND SSPL-1.0` from hiding behind the MIT part.
- **Exceptions need a reason and can expire.** A waiver nobody can explain, or one granted "until the migration" a year ago, is reported again.
- **Unknown is never allowed silently.** Free-text licenses that cannot be mapped become `LicenseRef-unknown-…` and need review.
- **No network calls.** It works offline on the SBOM you give it. It does not look up licenses from registries, so a missing license stays a finding rather than a guess.

## Limits

- This is a policy and hygiene check, not legal advice. `review` means a person should decide.
- It trusts the licenses recorded in the SBOM. It does not scan source files for license texts.
- CycloneDX XML and SPDX tag-value are not read; convert them to JSON first (both projects ship converters).
- Vulnerabilities are out of scope; use an SCA or OSV scanner on the same SBOM.

## Tests

```bash
pytest -q
```

25 test cases cover license normalisation, expression parsing and malformed expressions, categories, verdicts for each distribution model, `OR`/`AND`/`WITH` evaluation, allow and deny lists, exceptions and their expiry, hygiene findings, CycloneDX and SPDX parsing, both examples end to end, the attribution CSV and the exit codes.

## License

MIT
