"""Apply a policy to the packages of an SBOM and collect findings."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date

from .licenses import LINKING_EXCEPTIONS, Lic, Op, category, leaves, normalise_license, parse_expression
from .policy import RANK, Policy

SEVERITIES = ("info", "low", "medium", "high")
VERDICT_SEVERITY = {"deny": "high", "review": "medium"}


@dataclass
class Finding:
    rule: str
    severity: str
    package: str
    message: str
    fix: str = ""

    def to_dict(self):
        return self.__dict__.copy()


@dataclass
class PackageResult:
    label: str
    license: str
    verdict: str           # allow | review | deny | missing
    chosen: str = ""       # for OR expressions: the option the verdict is based on
    categories: list = field(default_factory=list)


@dataclass
class Report:
    source: str
    distribution: str
    packages: list
    findings: list

    def count(self, severity: str) -> int:
        return sum(f.severity == severity for f in self.findings)

    def worst(self) -> str:
        sev = [SEVERITIES.index(f.severity) for f in self.findings]
        return SEVERITIES[max(sev)] if sev else "none"

    def verdicts(self) -> Counter:
        return Counter(p.verdict for p in self.packages)

    def categories(self) -> Counter:
        return Counter(c for p in self.packages for c in set(p.categories))

    def to_dict(self):
        return {"source": self.source, "distribution": self.distribution,
                "summary": {"packages": len(self.packages), **{s: self.count(s) for s in SEVERITIES},
                            "verdicts": dict(self.verdicts())},
                "packages": [p.__dict__ for p in self.packages],
                "findings": [f.to_dict() for f in self.findings]}


def _leaf_decision(policy: Policy, leaf: Lic) -> tuple[str, str]:
    cat = category(leaf.id)
    if leaf.exception in LINKING_EXCEPTIONS and cat == "strong-copyleft":
        cat = "weak-copyleft"   # e.g. GPL-2.0 WITH Classpath-exception-2.0 behaves like LGPL for linking
        if leaf.id in policy.deny or leaf.id in policy.allow or leaf.id in policy.review:
            return policy.decision(leaf.id), cat
        return policy.rules.get(cat, "review"), cat
    return policy.decision(leaf.id), cat


def evaluate(policy: Policy, node) -> tuple[str, str]:
    """Return (verdict, text of the option the verdict rests on). OR takes the best option, AND the worst."""
    if isinstance(node, Lic):
        text = f"{node.id} WITH {node.exception}" if node.exception else node.id
        return _leaf_decision(policy, node)[0], text
    results = [evaluate(policy, a) for a in node.args]
    if node.op == "OR":
        verdict, text = min(results, key=lambda r: RANK[r[0]])
        return verdict, text
    verdict = max((r[0] for r in results), key=RANK.get)
    return verdict, " AND ".join(r[1] for r in results)


def audit(packages, policy: Policy, source: str = "", today: date | None = None) -> Report:
    today = today or date.today()
    findings: list[Finding] = []
    results: list[PackageResult] = []

    for pkg in packages:
        label = pkg.label
        if not pkg.license:
            sev = "high" if policy.distribution == "distributed" else "medium"
            findings.append(Finding("no-license", sev, label, "no license information in the SBOM",
                                    "check the package's repository and record the license, or remove it"))
            results.append(PackageResult(label, "", "missing"))
        else:
            try:
                tree = parse_expression(pkg.license)
            except ValueError as e:
                findings.append(Finding("bad-expression", "medium", label, str(e),
                                        "fix the license expression in the SBOM generator config"))
                results.append(PackageResult(label, pkg.license, "review"))
                tree = None
            if tree is not None:
                raw_ids = [t for t in pkg.license.replace("(", " ").replace(")", " ").split()
                           if t.upper() not in ("AND", "OR", "WITH")]
                if " AND " not in pkg.license.upper() and " OR " not in pkg.license.upper() \
                        and " WITH " not in pkg.license.upper():
                    raw_ids = [pkg.license]
                for raw in raw_ids:
                    spdx, changed = normalise_license(raw)
                    if spdx.startswith("LicenseRef-unknown"):
                        findings.append(Finding("unknown-license", "medium", label,
                                                f"license {raw!r} is not a known SPDX id",
                                                "map it to an SPDX id or add it to the policy"))
                    elif changed:
                        findings.append(Finding("non-spdx-name", "info", label,
                                                f"license {raw!r} read as {spdx}",
                                                "emit SPDX ids from the SBOM generator"))
                verdict, chosen = evaluate(policy, tree)
                cats = sorted({_leaf_decision(policy, lf)[1] for lf in leaves(tree)})
                if verdict != "allow":
                    offending = [lf.id for lf in leaves(tree) if RANK[_leaf_decision(policy, lf)[0]] > 0]
                    ex = next((e for lid in offending + [""] if (e := policy.exception_for(pkg, lid))), None)
                    if ex and ex.expires and ex.expires < today:
                        findings.append(Finding("exception-expired", "medium", label,
                                                f"policy exception expired on {ex.expires.isoformat()} ({ex.reason})",
                                                "renew the exception after review or replace the package"))
                        ex = None
                    if ex:
                        findings.append(Finding("exception-applied", "info", label,
                                                f"{verdict} for {chosen} waived: {ex.reason}"
                                                + (f" (until {ex.expires.isoformat()})" if ex.expires else "")))
                        verdict = "allow"
                    else:
                        what = "is not allowed" if verdict == "deny" else "needs legal review"
                        findings.append(Finding(f"license-{verdict}", VERDICT_SEVERITY[verdict], label,
                                                f"{chosen} {what} for {policy.distribution} use",
                                                "replace the package, buy a commercial license or record a "
                                                "reviewed exception in the policy"))
                results.append(PackageResult(label, pkg.license, verdict,
                                             chosen if isinstance(tree, Op) and tree.op == "OR" else "", cats))
        if policy.require_version and not pkg.version:
            findings.append(Finding("no-version", "low", label, "package has no version",
                                    "pin versions so the SBOM can be matched to advisories"))
        if policy.require_purl and not pkg.purl:
            findings.append(Finding("no-purl", "low", label, "package has no purl",
                                    "enable purl output in the SBOM generator"))
        for note in pkg.notes:
            findings.append(Finding("license-mismatch", "info", label, note,
                                    "confirm which license applies and record it as concluded"))

    versions = defaultdict(set)
    for pkg in packages:
        if pkg.version:
            versions[pkg.key].add(pkg.version)
    for key, vs in sorted(versions.items()):
        if len(vs) > 1:
            findings.append(Finding("duplicate-versions", "low", key.split(":", 1)[1],
                                    f"{len(vs)} versions shipped: {', '.join(sorted(vs))}",
                                    "align on one version to cut size and patching work"))

    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.package, f.rule))
    return Report(source, policy.distribution, results, findings)
