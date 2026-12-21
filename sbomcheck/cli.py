"""Command line: sbomcheck audit SBOM.json [--policy policy.yaml] [--fail-on high]."""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .audit import SEVERITIES, audit
from .policy import DISTRIBUTIONS, load_policy
from .report import attribution_csv, to_json, to_markdown, to_text
from .sbom import load_sbom


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sbomcheck", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="check an SBOM against a license policy")
    a.add_argument("sbom")
    a.add_argument("--policy", help="YAML policy file (default: built-in rules)")
    a.add_argument("--distribution", choices=DISTRIBUTIONS, help="override the policy's distribution model")
    a.add_argument("--json", help="write the full report as JSON")
    a.add_argument("--md", help="write a Markdown report")
    a.add_argument("--notice", help="write a third-party attribution CSV")
    a.add_argument("--fail-on", choices=SEVERITIES[1:], default="high",
                   help="exit 1 if any finding is at or above this severity (default high)")
    a.add_argument("--today", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        if args.distribution:
            from .policy import DEFAULT_RULES
            policy.distribution = args.distribution
            policy.rules = {**DEFAULT_RULES[args.distribution]}
        source, packages = load_sbom(args.sbom)
    except (OSError, ValueError) as e:
        print(f"sbomcheck: {e}", file=sys.stderr)
        return 2

    report = audit(packages, policy, source, date.fromisoformat(args.today) if args.today else None)
    sys.stdout.write(to_text(report))
    if args.json:
        Path(args.json).write_text(to_json(report), encoding="utf-8")
    if args.md:
        Path(args.md).write_text(to_markdown(report), encoding="utf-8")
    if args.notice:
        Path(args.notice).write_text(attribution_csv(packages), encoding="utf-8")
    limit = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= limit for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
