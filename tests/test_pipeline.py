import json
from pathlib import Path

from aarta.orchestrator import Orchestrator


def test_validate_scope():
    o = Orchestrator()
    assert o.validate_scope("127.0.0.1") is True


def test_run_pipeline_generates_report(tmp_path):
    out_json = tmp_path / "aarta_report.json"
    out_pdf = tmp_path / "aarta_report.pdf"
    o = Orchestrator()
    res = o.run_pipeline(
        "127.0.0.1", mode="mock", scenario_id="sqli_web_app", out_json=str(out_json), out_pdf=str(out_pdf)
    )
    assert Path(out_json).exists()
    data = json.load(open(out_json, encoding="utf-8"))
    assert "findings" in data and "attack_chains" in data
