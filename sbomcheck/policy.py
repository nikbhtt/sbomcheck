"""License policy: what is allowed, what needs legal review and what is denied, per distribution model."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from .licenses import category

DISTRIBUTIONS = ("internal", "saas", "distributed")

# Sensible defaults per distribution model. AGPL bites as soon as users reach the software over a
# network; GPL bites when you ship binaries to customers.
DEFAULT_RULES = {
    "internal": {"permissive": "allow", "weak-copyleft": "allow", "strong-copyleft": "allow",
                 "network-copyleft": "review", "source-available": "review", "unknown": "review"},
    "saas": {"permissive": "allow", "weak-copyleft": "allow", "strong-copyleft": "review",
             "network-copyleft": "deny", "source-available": "review", "unknown": "review"},
    "distributed": {"permissive": "allow", "weak-copyleft": "review", "strong-copyleft": "deny",
                    "network-copyleft": "deny", "source-available": "deny", "unknown": "review"},
}
RANK = {"allow": 0, "review": 1, "deny": 2}


@dataclass
class Exception_:
    package: str              # name, or ecosystem:name
    license: str = ""         # optional: only this license
    reason: str = ""
    expires: date | None = None


@dataclass
class Policy:
    distribution: str = "saas"
    rules: dict = field(default_factory=dict)          # category -> allow|review|deny
    allow: set = field(default_factory=set)            # license ids always allowed
    deny: set = field(default_factory=set)             # license ids always denied
    review: set = field(default_factory=set)
    exceptions: list = field(default_factory=list)
    require_version: bool = True
    require_purl: bool = False

    def decision(self, spdx_id: str) -> str:
        if spdx_id in self.deny:
            return "deny"
        if spdx_id in self.allow:
            return "allow"
        if spdx_id in self.review:
            return "review"
        return self.rules.get(category(spdx_id), "review")

    def exception_for(self, pkg, spdx_id: str):
        for ex in self.exceptions:
            names = {pkg.name.lower(), pkg.key}
            if ex.package.lower() in names and (not ex.license or ex.license == spdx_id):
                return ex
        return None


def make_policy(data: dict | None = None) -> Policy:
    data = data or {}
    dist = data.get("distribution", "saas")
    if dist not in DISTRIBUTIONS:
        raise ValueError(f"distribution must be one of {', '.join(DISTRIBUTIONS)}, got {dist!r}")
    rules = dict(DEFAULT_RULES[dist])
    for cat, verdict in (data.get("categories") or {}).items():
        if verdict not in RANK:
            raise ValueError(f"category {cat}: verdict must be allow, review or deny")
        rules[cat] = verdict
    exceptions = []
    for e in data.get("exceptions") or []:
        if "package" not in e or not e.get("reason"):
            raise ValueError("each exception needs a package and a reason")
        exp = e.get("expires")
        if isinstance(exp, str):
            exp = date.fromisoformat(exp)
        exceptions.append(Exception_(e["package"], e.get("license", ""), e["reason"], exp))
    overlap = set(data.get("allow") or []) & set(data.get("deny") or [])
    if overlap:
        raise ValueError(f"licenses both allowed and denied: {', '.join(sorted(overlap))}")
    return Policy(dist, rules, set(data.get("allow") or []), set(data.get("deny") or []),
                  set(data.get("review") or []), exceptions, bool(data.get("require_version", True)),
                  bool(data.get("require_purl", False)))


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return make_policy()
    return make_policy(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})
