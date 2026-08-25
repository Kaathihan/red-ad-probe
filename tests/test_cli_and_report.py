"""CLI and report rendering tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from red_ad_probe.cli import main
from red_ad_probe.models import Finding, ReconResult, Severity


def test_cli_init_sample_and_probe_tenant(tmp_path: Path) -> None:
    sample_file = tmp_path / "tenant-posture.json"
    md_file = tmp_path / "findings.md"
    json_file = tmp_path / "findings.json"

    rc = main(["init-sample", "--out", str(sample_file)])
    assert rc == 0
    assert sample_file.exists()

    rc2 = main(
        [
            "probe-tenant",
            "--input",
            str(sample_file),
            "--md",
            str(md_file),
            "--json",
            str(json_file),
        ]
    )
    assert rc2 == 0
    assert md_file.exists()
    assert json_file.exists()

    md_text = md_file.read_text(encoding="utf-8")
    assert "MITRE ATT&CK" in md_text
    assert "ENTRA-AUTH-001" in md_text

    parsed = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed["mode"] == "cloud-probe"
    assert parsed["summary"]["high"] >= 1


def test_cli_recon_writes_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_result = ReconResult(
        target="example.com",
        findings=[
            Finding(
                id="RECON-TEST-001",
                title="Test Finding",
                severity=Severity.MEDIUM,
                category="Test",
                description="Test desc",
                evidence="ev|1",
                mitre_attack="TA0043",
                owasp="A05:2021",
                remediation="Fix it",
                target="example.com",
            )
        ],
    )
    monkeypatch.setattr(
        "red_ad_probe.cli.run_external_recon",
        lambda domain, timeout=10.0: fake_result,
    )

    md_file = tmp_path / "recon.md"
    json_file = tmp_path / "recon.json"
    rc = main(["recon", "--domain", "example.com", "--md", str(md_file), "--json", str(json_file)])
    assert rc == 0
    assert "RECON-TEST-001" in md_file.read_text(encoding="utf-8")
    assert json.loads(json_file.read_text(encoding="utf-8"))["target"] == "example.com"


def test_cli_live_graph_without_token_returns_nonzero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GRAPH_TOKEN", raising=False)
    rc = main(["probe-tenant", "--live-graph"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "GRAPH_TOKEN" in captured.err
