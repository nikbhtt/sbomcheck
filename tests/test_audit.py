from datetime import date

import pytest

from sbomcheck.audit import audit, evaluate
from sbomcheck.licenses import parse_expression
from sbomcheck.policy import make_policy
from sbomcheck.sbom import Package, parse_sbom

TODAY = date(2026, 12, 21)


def pkg(name, lic, version="1.0", purl=None):
    purl = f"pkg:pypi/{name}@{version}" if purl is None else purl
    return Package(name, version, purl, lic, "pypi" if purl else "")


def rules(report):
    return sorted((f.rule, f.package) for f in report.findings)


@pytest.mark.parametrize("dist,lic,verdict", [
    ("saas", "AGPL-3.0-only", "deny"), ("internal", "AGPL-3.0-only", "review"),
    ("saas", "GPL-3.0-only", "review"), ("distributed", "GPL-3.0-only", "deny"),
    ("distributed", "LGPL-2.1-only", "review"), ("saas", "LGPL-2.1-only", "allow"),
    ("distributed", "MIT", "allow"),
])
def test_verdict_depends_on_distribution_model(dist, lic, verdict):
    assert evaluate(make_policy({"distribution": dist}), parse_expression(lic))[0] == verdict


def test_or_takes_best_option_and_and_takes_worst():
    p = make_policy({"distribution": "saas"})
    assert evaluate(p, parse_expression("AGPL-3.0-only OR MIT")) == ("allow", "MIT")
    assert evaluate(p, parse_expression("MIT AND SSPL-1.0"))[0] == "deny"


def test_linking_exception_turns_gpl_into_weak_copyleft():
    p = make_policy({"distribution": "distributed"})
    assert evaluate(p, parse_expression("GPL-2.0-only"))[0] == "deny"
    assert evaluate(p, parse_expression("GPL-2.0-only WITH Classpath-exception-2.0"))[0] == "review"


def test_explicit_lists_override_categories():
    p = make_policy({"distribution": "saas", "allow": ["LicenseRef-Acme-Commercial"], "deny": ["WTFPL"]})
    r = audit([pkg("charts", "LicenseRef-Acme-Commercial"), pkg("fun", "WTFPL")], p, today=TODAY)
    assert {x.label: x.verdict for x in r.packages} == {"charts@1.0": "allow", "fun@1.0": "deny"}


def test_exceptions_waive_until_they_expire():
    p = make_policy({"distribution": "saas", "exceptions": [
        {"package": "pdfkit", "reason": "commercial licence", "expires": "2027-01-31"},
        {"package": "oldlib", "reason": "migration", "expires": "2026-12-01"}]})
    r = audit([pkg("pdfkit", "AGPL-3.0-only"), pkg("oldlib", "AGPL-3.0-only")], p, today=TODAY)
    assert {x.label: x.verdict for x in r.packages} == {"pdfkit@1.0": "allow", "oldlib@1.0": "deny"}
    assert ("exception-expired", "oldlib@1.0") in rules(r) and ("exception-applied", "pdfkit@1.0") in rules(r)
    with pytest.raises(ValueError):
        make_policy({"exceptions": [{"package": "x"}]})   # a reason is required


def test_hygiene_findings():
    p = make_policy({"distribution": "distributed", "require_purl": True})
    r = audit([pkg("a", "", version="2"), pkg("b", "MIT", version=""), pkg("c", "MIT", purl=""),
               pkg("lodash", "MIT", "4.17.15"), pkg("lodash", "MIT", "4.17.21"),
               pkg("d", "Vendor Proprietary EULA"), pkg("e", "MIT OR (Apache-2.0")], p, today=TODAY)
    got = rules(r)
    assert ("no-license", "a@2") in got and next(f for f in r.findings if f.rule == "no-license").severity == "high"
    assert ("no-version", "b") in got and ("no-purl", "c@1.0") in got
    assert ("duplicate-versions", "lodash") in got
    assert ("unknown-license", "d@1.0") in got and ("bad-expression", "e@1.0") in got


def test_parses_cyclonedx_nested_components_and_spdx_documents():
    cdx = {"bomFormat": "CycloneDX", "components": [
        {"type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1",
         "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "Apache 2.0"}}],
         "components": [{"type": "library", "name": "b", "version": "2", "licenses": [{"expression": "ISC"}]}]}]}
    src, pk = parse_sbom(cdx)
    assert src == "cyclonedx" and [(p.name, p.license, p.ecosystem) for p in pk] == [
        ("a", "MIT AND (Apache 2.0)", "npm"), ("b", "ISC", "")]
    spdx = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-root"], "packages": [
        {"SPDXID": "SPDXRef-root", "name": "product", "licenseConcluded": "NOASSERTION"},
        {"SPDXID": "SPDXRef-1", "name": "x", "versionInfo": "3", "licenseConcluded": "NOASSERTION",
         "licenseDeclared": "BSD-2-Clause"},
        {"SPDXID": "SPDXRef-2", "name": "y", "licenseConcluded": "MIT", "licenseDeclared": "Apache-2.0"}]}
    src, pk = parse_sbom(spdx)
    assert src == "spdx" and [(p.name, p.license) for p in pk] == [("x", "BSD-2-Clause"), ("y", "MIT")]
    assert pk[1].notes == ["declared Apache-2.0, concluded MIT"]
    with pytest.raises(ValueError):
        parse_sbom({"hello": "world"})
