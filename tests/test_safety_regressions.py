import json

import pytest

from aarta import config
from aarta.config import get_variant_config
from aarta.agents.analysis import AnalysisAgent
from aarta.benchmark import _compute_false_positive_rate
from aarta.core.memory import ScanMemory
from aarta.core.scope_validator import ScopeValidationError, validate_scope
from aarta.orchestrator import Orchestrator
from aarta.schemas import SharedContext
from aarta.llm.adapter import LLMAdapter
from aarta.tools.nmap_tool import run_nmap


def test_default_allowlist_accepts_loopback_only():
    assert validate_scope("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ScopeValidationError):
        validate_scope("203.0.113.10")


@pytest.mark.parametrize("target", ["127.0.0.1; whoami", "http://user:pass@127.0.0.1/", "ftp://127.0.0.1"])
def test_scope_rejects_injection_credentials_and_non_http_schemes(target):
    with pytest.raises(ScopeValidationError):
        validate_scope(target)


def test_real_pipeline_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_REAL_TOOLS", False)
    with pytest.raises(PermissionError, match="Real security tools are disabled"):
        Orchestrator().run_pipeline("127.0.0.1", mode="real")


def test_real_tool_wrapper_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_REAL_TOOLS", False)
    with pytest.raises(PermissionError, match="Real tools are disabled"):
        run_nmap("127.0.0.1")


def test_in_memory_scan_history_persists_between_connections():
    memory = ScanMemory(in_memory=True)
    memory.write_scan("target-a", "2026-11-23", ["CVE-2025-1000"], {"CVE-2025-1000": 4.2})
    assert memory.read_prior_scan("target-a")["cve_list"] == ["CVE-2025-1000"]


def test_scenario_memory_keys_are_not_small_pseudo_ip_hashes():
    memory = ScanMemory(in_memory=True)
    assert memory.hash_scenario_id("scenario-a").startswith("scenario:")
    assert memory.hash_scenario_id("scenario-a") != memory.hash_scenario_id("scenario-b")


def test_benchmark_false_positive_rate_uses_labeled_negative_set():
    report = {"findings": [{"id": "fp-1"}, {"id": "tp-1"}]}
    assert _compute_false_positive_rate(report, known_false_positive_ids={"fp-1", "fp-2"}) == 0.5


def test_mock_analysis_does_not_invent_cvss_scores():
    result = AnalysisAgent().adapter.analyze(SharedContext(target="127.0.0.1", scenario_id="sqli_web_app"))
    assert result["severity_assessments"]
    assert all(item.cvss_base is None for item in result["severity_assessments"])


def test_offline_analysis_without_scenario_does_not_invent_a_chain_or_severity():
    result = LLMAdapter().analyze(SharedContext(target="127.0.0.1"))
    assert result["attack_chains"] == []
    assert result["severity_assessments"] == []


def test_single_agent_variant_retains_validation_gating():
    variant = get_variant_config("AARTA-SingleAgent")
    assert variant.gating.enabled is True
    assert variant.llm.use_chain_of_thought is False


def test_mock_pipeline_report_is_labeled_and_structured(tmp_path):
    json_path = tmp_path / "nested" / "report.json"
    pdf_path = tmp_path / "nested" / "report.pdf"
    context = Orchestrator().run_pipeline(
        "127.0.0.1", scenario_id="sqli_web_app", out_json=str(json_path), out_pdf=str(pdf_path)
    )
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["simulated"] is True
    assert report["execution_summary"]["mode"] == "mock"
    assert report["execution_summary"]["execution_path"] == context.execution_path
    assert {"services", "findings", "severity_assessments", "explanations"} <= report.keys()
    assert all(item["remediation_guidance"] for item in report["findings"])
    assert pdf_path.exists()
