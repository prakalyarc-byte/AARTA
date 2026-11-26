import json
from pathlib import Path

from aarta.agents.report import ReportAgent
from aarta.schemas import SharedContext, VulnIndicator, ExploitResult, AttackChain, SeverityAssessment


def test_report_writes_json_and_pdf(tmp_path):
    ctx = SharedContext(target="127.0.0.1", scenario_id="sqli_web_app")
    ctx.vuln_indicators = [VulnIndicator(id="i1", source="nikto", description="desc", confidence=0.9)]
    ctx.exploit_results = [ExploitResult(indicator_id="i1", success=True, access="poc", poc_ref=None)]
    ctx.attack_chains = [AttackChain(steps=["a", "b"], confidence=0.9)]
    ctx.severity_assessments = [SeverityAssessment(cvss_base=7.0, justification="just")]

    out_json = tmp_path / "report.json"
    out_pdf = tmp_path / "report.pdf"
    agent = ReportAgent()
    res = agent.run(ctx, out_json=str(out_json), out_pdf=str(out_pdf))

    assert Path(res).exists()
    data = json.load(open(res, encoding="utf-8"))
    assert data["target"] == "127.0.0.1"
    assert "findings" in data
