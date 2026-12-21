import pytest

from sbomcheck.licenses import Lic, Op, category, leaves, normalise_license, parse_expression


def test_normalises_common_free_text_and_deprecated_ids():
    assert normalise_license("MIT License") == ("MIT", True)
    assert normalise_license("Apache License, Version 2.0") == ("Apache-2.0", True)
    assert normalise_license("GPL-2.0+") == ("GPL-2.0-or-later", True)
    assert normalise_license("BSD-3-Clause") == ("BSD-3-Clause", False)
    assert normalise_license("mit") == ("MIT", True)
    assert normalise_license("Some Vendor EULA v3")[0] == "LicenseRef-unknown-some-vendor-eula-v3"


def test_parses_precedence_parentheses_and_with():
    tree = parse_expression("MIT OR Apache-2.0 AND GPL-2.0-only WITH Classpath-exception-2.0")
    assert tree == Op("OR", (Lic("MIT"), Op("AND", (Lic("Apache-2.0"), Lic("GPL-2.0-only", "Classpath-exception-2.0")))))
    tree = parse_expression("(MIT OR Apache-2.0) AND BSD-3-Clause")
    assert isinstance(tree, Op) and tree.op == "AND" and [l.id for l in leaves(tree)] == ["MIT", "Apache-2.0", "BSD-3-Clause"]
    assert parse_expression("Apache License 2.0") == Lic("Apache-2.0")


@pytest.mark.parametrize("bad", ["", "MIT AND", "(MIT OR Apache-2.0", "MIT WITH", "AND MIT", "MIT Apache-2.0)"])
def test_rejects_malformed_expressions(bad):
    with pytest.raises(ValueError):
        parse_expression(bad)


def test_categories():
    assert category("MIT") == "permissive"
    assert category("LGPL-2.1-or-later") == "weak-copyleft"
    assert category("GPL-3.0-only") == "strong-copyleft"
    assert category("AGPL-3.0-only") == "network-copyleft"
    assert category("LicenseRef-Acme") == "unknown"
