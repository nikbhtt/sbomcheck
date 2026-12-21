"""SPDX license expressions: normalise common non-SPDX names, parse AND / OR / WITH, and categorise."""
from __future__ import annotations

import re
from dataclasses import dataclass

# Free-text names that real SBOM tools emit, mapped to SPDX ids. Keys are compared case-insensitively
# after collapsing whitespace.
ALIASES = {
    "mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT",
    "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache 2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause", "new bsd license": "BSD-3-Clause", "bsd license": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause", "simplified bsd": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause",
    "isc license": "ISC", "python software foundation license": "PSF-2.0", "psf": "PSF-2.0",
    "mozilla public license 2.0": "MPL-2.0", "mpl 2.0": "MPL-2.0",
    "gplv2": "GPL-2.0-only", "gpl-2.0": "GPL-2.0-only", "gpl v2": "GPL-2.0-only", "gnu gpl v2": "GPL-2.0-only",
    "gpl-2.0+": "GPL-2.0-or-later", "gplv3": "GPL-3.0-only", "gpl-3.0": "GPL-3.0-only", "gpl v3": "GPL-3.0-only",
    "gpl-3.0+": "GPL-3.0-or-later", "lgplv2.1": "LGPL-2.1-only", "lgpl-2.1": "LGPL-2.1-only",
    "lgplv3": "LGPL-3.0-only", "lgpl-3.0": "LGPL-3.0-only", "agplv3": "AGPL-3.0-only", "agpl-3.0": "AGPL-3.0-only",
    "eclipse public license 2.0": "EPL-2.0", "epl 2.0": "EPL-2.0", "unlicense": "Unlicense",
    "public domain": "LicenseRef-public-domain", "cc0": "CC0-1.0", "zlib": "Zlib",
}

CATEGORIES = {
    "permissive": {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0", "Zlib", "Unlicense",
                   "CC0-1.0", "0BSD", "BSL-1.0", "Python-2.0", "MIT-0", "X11", "LicenseRef-public-domain"},
    "weak-copyleft": {"LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-2.0",
                      "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1"},
    "strong-copyleft": {"GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later"},
    "network-copyleft": {"AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"},
    "source-available": {"BUSL-1.1", "Elastic-2.0", "CC-BY-NC-4.0", "Commons-Clause"},
}
# Deprecated SPDX ids still common in older SBOMs.
DEPRECATED = {"GPL-2.0": "GPL-2.0-only", "GPL-2.0+": "GPL-2.0-or-later", "GPL-3.0": "GPL-3.0-only",
              "GPL-3.0+": "GPL-3.0-or-later", "LGPL-2.1": "LGPL-2.1-only", "LGPL-2.1+": "LGPL-2.1-or-later",
              "LGPL-3.0": "LGPL-3.0-only", "AGPL-3.0": "AGPL-3.0-only"}
# Exceptions that remove the copyleft effect for linking.
LINKING_EXCEPTIONS = {"Classpath-exception-2.0", "GCC-exception-3.1", "LLVM-exception", "Autoconf-exception-3.0"}

_SPDX_ID = re.compile(r"^(LicenseRef-[A-Za-z0-9.\-]+|[A-Za-z0-9][A-Za-z0-9.\-]*\+?)$")


def normalise_license(name: str) -> tuple[str, bool]:
    """Return (spdx_id, changed). Unknown text comes back as LicenseRef-unknown-<slug>."""
    raw = name.strip()
    key = re.sub(r"\s+", " ", raw).lower()
    if key in ALIASES:
        return ALIASES[key], True
    if raw in DEPRECATED:
        return DEPRECATED[raw], True
    for ids in CATEGORIES.values():
        for i in ids:
            if i.lower() == key:
                return i, i != raw
    if _SPDX_ID.match(raw) and not raw.lower().startswith("licenseref-unknown"):
        return raw, False
    slug = re.sub(r"[^a-z0-9]+", "-", key).strip("-")[:40] or "empty"
    return f"LicenseRef-unknown-{slug}", True


def category(spdx_id: str) -> str:
    for cat, ids in CATEGORIES.items():
        if spdx_id in ids:
            return cat
    return "unknown"


# ---- expression parsing ------------------------------------------------------------------------------

@dataclass(frozen=True)
class Lic:
    id: str
    exception: str = ""


@dataclass(frozen=True)
class Op:
    op: str            # "AND" or "OR"
    args: tuple


def _tokens(expr: str) -> list[str]:
    return re.findall(r"\(|\)|[^\s()]+", expr)


def parse_expression(expr: str):
    """Parse an SPDX expression. Free-text license names (with spaces) are treated as one license."""
    expr = expr.strip()
    if not expr:
        raise ValueError("empty license expression")
    toks = _tokens(expr)
    upper = [t.upper() for t in toks]
    if not any(t in ("AND", "OR", "WITH", "(", ")") for t in upper) and len(toks) > 1:
        return Lic(normalise_license(expr)[0])
    pos = 0

    def peek():
        return upper[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def primary():
        if peek() == "(":
            take()
            node = disjunction()
            if peek() != ")":
                raise ValueError(f"missing ')' in {expr!r}")
            take()
            return node
        if peek() in (None, ")", "AND", "OR", "WITH"):
            raise ValueError(f"expected a license id in {expr!r}")
        lic = normalise_license(take())[0]
        if peek() == "WITH":
            take()
            if peek() in (None, "(", ")", "AND", "OR"):
                raise ValueError(f"WITH needs an exception id in {expr!r}")
            return Lic(lic, take())
        return Lic(lic)

    def conjunction():
        args = [primary()]
        while peek() == "AND":
            take()
            args.append(primary())
        return args[0] if len(args) == 1 else Op("AND", tuple(args))

    def disjunction():
        args = [conjunction()]
        while peek() == "OR":
            take()
            args.append(conjunction())
        return args[0] if len(args) == 1 else Op("OR", tuple(args))

    node = disjunction()
    if pos != len(toks):
        raise ValueError(f"unexpected {toks[pos]!r} in {expr!r}")
    return node


def leaves(node) -> list[Lic]:
    if isinstance(node, Lic):
        return [node]
    return [leaf for a in node.args for leaf in leaves(a)]
