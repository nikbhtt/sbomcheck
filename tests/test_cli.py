import csv
import json
from pathlib import Path

from sbomcheck.cli import main

EX = Path(__file__).resolve().parent.parent / "examples"


def test_saas_example_end_to_end(tmp_path, capsys):
    js, md, notice = tmp_path / "r.json", tmp_path / "r.md", tmp_path / "notice.csv"
    code = main(["audit", str(EX / "saas-app.cdx.json"), "--policy", str(EX / "policy-saas.yaml"),
                 "--today", "2026-12-21", "--json", str(js), "--md", str(md), "--notice", str(notice)])
    assert code == 1                                   # SSPL in a SaaS product is denied
    data = json.loads(js.read_text())
    assert data["summary"]["packages"] == 18 and data["summary"]["high"] == 1
    assert data["summary"]["verdicts"] == {"allow": 13, "review": 3, "deny": 1, "missing": 1}
    denied = [f["package"] for f in data["findings"] if f["rule"] == "license-deny"]
    assert denied == ["mongodb-memory-server@9.1.6"]
    assert "| network-copyleft |" in md.read_text()
    rows = list(csv.DictReader(notice.open()))
    assert len(rows) == 18 and {"package": "left-pad", "version": "1.3.0", "license": "UNKNOWN",
                                "purl": "pkg:npm/left-pad@1.3.0"} in rows
    assert "mongodb-memory-server" in capsys.readouterr().out


def test_distributed_example_and_fail_on_threshold():
    args = ["audit", str(EX / "desktop-app.spdx.json"), "--policy", str(EX / "policy-distributed.yaml")]
    assert main(args) == 1
    # used only internally, GPL is fine and a missing license is a medium finding, so no high findings
    assert main(args + ["--distribution", "internal", "--fail-on", "high"]) == 0


def test_usage_errors_exit_2(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["audit", str(bad)]) == 2
    policy = tmp_path / "p.yaml"
    policy.write_text("distribution: mars\n")
    assert main(["audit", str(EX / "saas-app.cdx.json"), "--policy", str(policy)]) == 2
