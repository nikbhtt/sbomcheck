"""Text, Markdown, JSON and attribution (NOTICE) output."""
from __future__ import annotations

import csv
import io
import json

from .audit import SEVERITIES, Report


def to_text(r: Report) -> str:
    v = r.verdicts()
    lines = [f"sbomcheck: {len(r.packages)} packages ({r.source}), policy for {r.distribution} use",
             f"allowed {v.get('allow', 0)}  review {v.get('review', 0)}  denied {v.get('deny', 0)}  "
             f"no license {v.get('missing', 0)}",
             "findings: " + "  ".join(f"{s} {r.count(s)}" for s in reversed(SEVERITIES)), ""]
    for f in r.findings:
        lines.append(f"[{f.severity.upper():6}] {f.rule:20} {f.package}: {f.message}")
        if f.fix and f.severity != "info":
            lines.append(f"{'':30}fix: {f.fix}")
    return "\n".join(lines).rstrip() + "\n"


def to_markdown(r: Report) -> str:
    v = r.verdicts()
    out = [f"# SBOM license audit ({r.distribution} use)", "",
           f"{len(r.packages)} packages from a {r.source} SBOM. Allowed {v.get('allow', 0)}, "
           f"needs review {v.get('review', 0)}, denied {v.get('deny', 0)}, no license {v.get('missing', 0)}.", "",
           "| License category | Packages |", "|---|---|"]
    for cat, n in sorted(r.categories().items()):
        out.append(f"| {cat} | {n} |")
    out += ["", "## Findings", ""]
    if not r.findings:
        out.append("No findings.")
    else:
        out += ["| Severity | Rule | Package | Detail | Fix |", "|---|---|---|---|---|"]
        for f in r.findings:
            out.append(f"| {f.severity} | {f.rule} | {f.package} | {f.message} | {f.fix} |".replace("\n", " "))
    return "\n".join(out) + "\n"


def to_json(r: Report) -> str:
    return json.dumps(r.to_dict(), indent=2)


def attribution_csv(packages) -> str:
    """Third-party notice list: one row per package and version with its license."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["package", "version", "license", "purl"])
    seen = set()
    for p in sorted(packages, key=lambda p: (p.name.lower(), p.version)):
        if (p.name, p.version) in seen:
            continue
        seen.add((p.name, p.version))
        w.writerow([p.name, p.version, p.license or "UNKNOWN", p.purl])
    return buf.getvalue()
