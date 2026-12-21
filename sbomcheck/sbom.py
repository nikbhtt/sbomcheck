"""Read CycloneDX JSON and SPDX 2.x JSON SBOMs into one package list."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

NO_ASSERTION = {"", "NOASSERTION", "NONE"}


@dataclass
class Package:
    name: str
    version: str = ""
    purl: str = ""
    license: str = ""          # SPDX expression as written in the SBOM ("" when absent)
    ecosystem: str = ""        # from the purl type: pypi, npm, maven, ...
    ref: str = ""              # bom-ref or SPDXID, for pointing back into the file
    source: str = ""           # "cyclonedx" or "spdx"
    notes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.ecosystem or '?'}:{self.name.lower()}"

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


def ecosystem_of(purl: str) -> str:
    if purl.startswith("pkg:") and "/" in purl:
        return purl[4:].split("/", 1)[0].lower()
    return ""


def _cdx_license(component: dict) -> str:
    parts = []
    for entry in component.get("licenses") or []:
        if "expression" in entry:
            parts.append(entry["expression"].strip())
            continue
        lic = entry.get("license") or {}
        value = (lic.get("id") or lic.get("name") or "").strip()
        if value:
            parts.append(value)
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    # several license entries on one component mean all of them apply
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def _walk_cdx(components: list, out: list[Package]) -> None:
    for c in components or []:
        if c.get("type", "library") in ("library", "framework", "application", "container", "file",
                                         "operating-system", "firmware", "device", "platform"):
            purl = c.get("purl", "") or ""
            out.append(Package(name=c.get("name", "").strip() or "(unnamed)", version=str(c.get("version", "") or ""),
                               purl=purl, license=_cdx_license(c), ecosystem=ecosystem_of(purl),
                               ref=c.get("bom-ref", ""), source="cyclonedx"))
        _walk_cdx(c.get("components") or [], out)


def _spdx_packages(doc: dict) -> list[Package]:
    out = []
    described = set(doc.get("documentDescribes") or [])
    for rel in doc.get("relationships") or []:
        if rel.get("relationshipType") == "DESCRIBES":
            described.add(rel.get("relatedSpdxElement"))
    for p in doc.get("packages") or []:
        if p.get("SPDXID") in described:
            continue  # the product itself, not a dependency
        purl = ""
        for ref in p.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
                break
        concluded = (p.get("licenseConcluded") or "").strip()
        declared = (p.get("licenseDeclared") or "").strip()
        lic = concluded if concluded not in NO_ASSERTION else declared
        pkg = Package(name=p.get("name", "").strip() or "(unnamed)", version=str(p.get("versionInfo", "") or ""),
                      purl=purl, license="" if lic in NO_ASSERTION else lic, ecosystem=ecosystem_of(purl),
                      ref=p.get("SPDXID", ""), source="spdx")
        if concluded and declared and concluded not in NO_ASSERTION and declared not in NO_ASSERTION \
                and concluded != declared:
            pkg.notes.append(f"declared {declared}, concluded {concluded}")
        out.append(pkg)
    return out


def parse_sbom(doc: dict) -> tuple[str, list[Package]]:
    if doc.get("bomFormat") == "CycloneDX":
        out: list[Package] = []
        _walk_cdx(doc.get("components") or [], out)
        return "cyclonedx", out
    if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        return "spdx", _spdx_packages(doc)
    raise ValueError("not a CycloneDX or SPDX JSON document (expected bomFormat or spdxVersion)")


def load_sbom(path: str | Path) -> tuple[str, list[Package]]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: invalid JSON ({e})") from e
    return parse_sbom(doc)
