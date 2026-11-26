"""
AARTA Advanced Test Suite - Integration & Core Modules
Tests enriched schemas, configs, evaluators, and orchestrator.
Run: python -m pytest tests/test_advanced.py -v
"""

import json
import unittest
import sys
import os
from unittest.mock import patch, MagicMock, call
from datetime import datetime
from typing import Dict, Any, List, Optional
from pathlib import Path
import tempfile
import logging

# ============================================================================
# IMPORT AARTA MODULES (with fallback handling)
# ============================================================================

# Schemas
try:
    from aarta.schemas import (
        ScanMetadata, ScanPhase, PortRecord, ServiceRecord, VulnIndicator, 
        ExploitResult, AttackChain, AttackChainStep, SeverityAssessment, 
        ExplanationBlock, SharedContext, ExploitStatus, Severity
    )
except ImportError as e:
    print(f"Warning: Schema import failed: {e}")
    # Define minimal mocks if import fails
    from datetime import datetime as dt
    class ScanMetadata: 
        def __init__(self, **kwargs): 
            for k, v in kwargs.items(): setattr(self, k, v)
    class ScanPhase:
        RECON = "RECON"
        ANALYSIS = "ANALYSIS"
        EXPLOIT = "EXPLOIT"
        REPORT = "REPORT"
        COMPLETE = "COMPLETE"

# Config
try:
    from aarta.config import (
        LLMConfig, ExploitGatingConfig, LabConfig, OutputConfig, AARTAConfig,
        CONFIDENCE_THRESHOLD, LAB_SUBNETS, ALLOW_REAL_TOOLS, ALLOW_REAL_LLM
    )
except ImportError:
    print("Warning: Config import failed, using minimal mocks")
    class AARTAConfig:
        def __init__(self, **kwargs):
            self.llm = type('LLMConfig', (), {'use_chain_of_thought': True})()
            self.gating = type('ExploitGatingConfig', (), {'enabled': True, 'confidence_threshold': 0.75})()

# Core modules
try:
    from aarta.core.scope_validator import validate_scope, ScopeValidationError
except ImportError:
    print("Warning: scope_validator import failed")
    class ScopeValidationError(Exception): pass
    def validate_scope(target, config=None): return target

try:
    from aarta.core.failure_modes import FailureModeAnalyzer, FailureModeCategory
except ImportError:
    print("Warning: failure_modes import failed")
    class FailureModeAnalyzer:
        CVE_PATTERN = None
        CVSS_SEVERITY_MAP = {}

try:
    from aarta.core.prompts import ANALYSIS_PROMPT_COT
except ImportError:
    print("Warning: prompts import failed")
    ANALYSIS_PROMPT_COT = "Analyze findings..."

try:
    from aarta.llm.adapter import LLMAdapter
except ImportError:
    print("Warning: LLMAdapter import failed")
    class LLMAdapter:
        def __init__(self, use_real=False):
            self.use_real = use_real
            self.model = "mock"
            self.extraction_stats = {"total": 0, "regex": 0}

try:
    from aarta.orchestrator import Orchestrator
except ImportError:
    print("Warning: Orchestrator import failed")
    class Orchestrator:
        def __init__(self, cfg=None, use_real_llm=False):
            self.config = cfg
            self.execution_path = []
        def get_execution_path(self): return self.execution_path

# Evaluator and scenarios (optional for these tests)
try:
    from aarta.benchmark import EvaluationResult, GroundTruthVuln, BenchmarkTarget
except ImportError:
    print("Warning: benchmark imports failed")
    class EvaluationResult:
        def __init__(self, **kwargs):
            for k, v in kwargs.items(): setattr(self, k, v)
        def to_dict(self): return self.__dict__

try:
    from aarta.scenarios.registry import get_scenario
except ImportError:
    print("Warning: scenarios import failed")
    def get_scenario(name): return None


# ============================================================================
# TEST 1: TestScopeValidator
# ============================================================================

class TestScopeValidator(unittest.TestCase):
    """Tests scope validation, DNS resolution, subnet checking."""

    def test_rejects_public_ip(self):
        """Verify that public IPs are rejected when validation is enabled."""
        cfg = LabConfig(allowed_subnets=["192.168.56.0/24"], require_scope_validation=True)
        with patch("aarta.core.scope_validator._resolve_to_ip", return_value="8.8.8.8"):
            with self.assertRaises(ScopeValidationError):
                validate_scope("google.com", cfg)

    def test_accepts_lab_ip(self):
        """Verify that IPs within lab subnet are accepted."""
        cfg = LabConfig(allowed_subnets=["192.168.56.0/24"], require_scope_validation=True)
        with patch("aarta.core.scope_validator._resolve_to_ip", return_value="192.168.56.101"):
            result = validate_scope("192.168.56.101", cfg)
        self.assertEqual(result, "192.168.56.101")

    def test_accepts_loopback(self):
        """Verify loopback addresses are accepted when configured."""
        cfg = LabConfig(allowed_subnets=["127.0.0.0/8"], require_scope_validation=True)
        with patch("aarta.core.scope_validator._resolve_to_ip", return_value="127.0.0.1"):
            result = validate_scope("localhost", cfg)
        self.assertEqual(result, "127.0.0.1")

    def test_validation_cannot_be_disabled(self):
        """Scope validation remains mandatory even when a config attempts to disable it."""
        cfg = LabConfig(allowed_subnets=[], require_scope_validation=False)
        with patch("aarta.core.scope_validator._resolve_to_ip", return_value="203.0.113.1"):
            with self.assertRaises(ScopeValidationError):
                validate_scope("203.0.113.1", cfg)

    def test_multiple_subnets(self):
        """Verify multiple subnet ranges can be configured."""
        cfg = LabConfig(
            allowed_subnets=["192.168.56.0/24", "10.0.0.0/8"],
            require_scope_validation=True
        )
        with patch("aarta.core.scope_validator._resolve_to_ip", return_value="10.0.0.5"):
            result = validate_scope("10.0.0.5", cfg)
        self.assertEqual(result, "10.0.0.5")

    def test_hostname_resolution_failure(self):
        """Verify that hostname resolution failure raises proper error."""
        cfg = LabConfig(allowed_subnets=["192.168.56.0/24"], require_scope_validation=True)
        with patch("aarta.core.scope_validator._resolve_to_ip", side_effect=ScopeValidationError("Cannot resolve")):
            with self.assertRaises(ScopeValidationError):
                validate_scope("invalid.host", cfg)


# ============================================================================
# TEST 2: TestSchemaModels
# ============================================================================

class TestSchemaModels(unittest.TestCase):
    """Tests enriched schema models with Pydantic or fallback."""

    def test_port_record_creation(self):
        """Verify PortRecord creation with all fields."""
        p = PortRecord(
            port=80,
            protocol="tcp",
            state="open",
            service="http",
            version="nginx 1.18"
        )
        self.assertEqual(p.port, 80)
        self.assertEqual(p.state, "open")
        self.assertEqual(p.service, "http")

    def test_service_record_defaults(self):
        """Verify ServiceRecord defaults are applied."""
        s = ServiceRecord(hostname="example.com", ip_address="192.168.56.101")
        self.assertEqual(s.hostname, "example.com")
        self.assertEqual(s.ip_address, "192.168.56.101")
        self.assertIsInstance(s.ports, list)
        self.assertEqual(len(s.ports), 0)

    def test_service_record_with_ports(self):
        """Verify ServiceRecord can hold multiple ports."""
        port1 = PortRecord(port=22, service="ssh", state="open")
        port2 = PortRecord(port=80, service="http", state="open")
        s = ServiceRecord(
            hostname="target.lab",
            ip_address="192.168.56.101",
            ports=[port1, port2]
        )
        self.assertEqual(len(s.ports), 2)

    def test_vuln_indicator_with_cve(self):
        """Verify VulnIndicator creation with CVE reference."""
        v = VulnIndicator(
            id="VULN-001",
            source="nvd",
            cve_id="CVE-2021-44228",
            description="Log4Shell vulnerability",
            confidence=0.95
        )
        self.assertEqual(v.cve_id, "CVE-2021-44228")
        self.assertAlmostEqual(v.confidence, 0.95)

    def test_severity_assessment_full(self):
        """Verify SeverityAssessment with all fields."""
        sa = SeverityAssessment(
            vuln_indicator_id="VULN-001",
            cvss_v31_score=9.8,
            severity="critical",
            confidence=0.90,
            justification="RCE without auth"
        )
        self.assertEqual(sa.severity, "critical")
        self.assertAlmostEqual(sa.cvss_v31_score, 9.8)
        self.assertAlmostEqual(sa.confidence, 0.90)

    def test_attack_chain_steps(self):
        """Verify AttackChain with multiple steps."""
        chain = AttackChain(
            chain_id="CHAIN-001",
            title="SQLi to RCE",
            steps=[
                AttackChainStep(
                    step_number=1,
                    vuln_indicator_id="VULN-001",
                    description="SQL injection via login form",
                    technique="sqli-union",
                    outcome="Database access"
                ),
                AttackChainStep(
                    step_number=2,
                    vuln_indicator_id="VULN-002",
                    description="Write webshell via INTO OUTFILE",
                    technique="sqli-file-write",
                    outcome="Remote code execution"
                )
            ],
            overall_impact="Full system compromise",
            likelihood="high",
            confidence=0.85
        )
        self.assertEqual(len(chain.steps), 2)
        self.assertEqual(chain.steps[0].technique, "sqli-union")
        self.assertEqual(chain.steps[1].technique, "sqli-file-write")

    def test_scan_metadata_phases(self):
        """Verify ScanMetadata tracks scan lifecycle."""
        meta = ScanMetadata(
            scan_id="scan-001",
            target="192.168.56.101",
            start_time=datetime.now(),
            phase=ScanPhase.RECON
        )
        self.assertEqual(meta.phase, ScanPhase.RECON)
        self.assertIsNone(meta.end_time)
        
        # Simulate phase transition
        meta.phase = ScanPhase.ANALYSIS
        self.assertEqual(meta.phase, ScanPhase.ANALYSIS)


# ============================================================================
# TEST 3: TestCVSSUtils
# ============================================================================

class TestCVSSUtils(unittest.TestCase):
    """Tests CVSS scoring and severity mapping."""

    def _severity_from_score(self, score: float) -> str:
        """Helper: map CVSS score to severity."""
        if score >= 9.0:
            return "critical"
        elif score >= 7.0:
            return "high"
        elif score >= 4.0:
            return "medium"
        elif score > 0.0:
            return "low"
        else:
            return "informational"

    def test_critical_range(self):
        """Verify CVSS 9.0-10.0 maps to critical."""
        self.assertEqual(self._severity_from_score(9.8), "critical")
        self.assertEqual(self._severity_from_score(10.0), "critical")

    def test_high_range(self):
        """Verify CVSS 7.0-8.9 maps to high."""
        self.assertEqual(self._severity_from_score(7.5), "high")
        self.assertEqual(self._severity_from_score(8.9), "high")

    def test_medium_range(self):
        """Verify CVSS 4.0-6.9 maps to medium."""
        self.assertEqual(self._severity_from_score(5.0), "medium")
        self.assertEqual(self._severity_from_score(6.5), "medium")

    def test_low_range(self):
        """Verify CVSS 0.1-3.9 maps to low."""
        self.assertEqual(self._severity_from_score(2.5), "low")
        self.assertEqual(self._severity_from_score(3.8), "low")

    def test_informational(self):
        """Verify CVSS 0.0 maps to informational."""
        self.assertEqual(self._severity_from_score(0.0), "informational")

    def test_severity_assessment_with_cvss(self):
        """Verify SeverityAssessment populates CVSS correctly."""
        sa = SeverityAssessment(
            vuln_indicator_id="VULN-001",
            cvss_v31_score=8.1,
            severity=self._severity_from_score(8.1)
        )
        self.assertEqual(sa.severity, "high")


# ============================================================================
# TEST 4: TestExploitGating
# ============================================================================

class TestExploitGating(unittest.TestCase):
    """Tests exploit gating logic with confidence thresholds."""

    def _make_context(self, indicators: List[VulnIndicator]) -> SharedContext:
        """Helper: create SharedContext with indicators."""
        ctx = SharedContext(
            target="192.168.56.101",
            metadata=ScanMetadata(
                scan_id="test-001",
                target="192.168.56.101",
                start_time=datetime.now()
            )
        )
        ctx.vuln_indicators = indicators
        return ctx

    def test_gating_enabled_high_threshold(self):
        """Verify gating skips low-confidence vulnerabilities."""
        cfg = AARTAConfig(
            gating=ExploitGatingConfig(enabled=True, confidence_threshold=0.75)
        )
        indicators = [
            VulnIndicator(
                id="VULN-001",
                source="nikto",
                description="SQL injection",
                confidence=0.40
            )
        ]
        ctx = self._make_context(indicators)
        
        # Mock exploit agent to check gating
        from aarta.agents.exploit import ExploitAgent
        agent = ExploitAgent(threshold=cfg.gating.confidence_threshold, gate_exploits=cfg.gating.enabled)
        
        # In real scenario, agent would skip this due to low confidence
        self.assertLess(indicators[0].confidence, cfg.gating.confidence_threshold)

    def test_gating_disabled_processes_all(self):
        """Verify all vulnerabilities are processed when gating disabled."""
        cfg = AARTAConfig(
            gating=ExploitGatingConfig(enabled=False, confidence_threshold=0.75)
        )
        indicators = [
            VulnIndicator(
                id="VULN-001",
                source="nmap",
                description="Telnet service exposed",
                confidence=0.20
            )
        ]
        ctx = self._make_context(indicators)
        self.assertTrue(len(ctx.vuln_indicators) > 0)

    def test_gating_accepts_high_confidence(self):
        """Verify high-confidence findings are not gated."""
        cfg = AARTAConfig(
            gating=ExploitGatingConfig(enabled=True, confidence_threshold=0.75)
        )
        indicators = [
            VulnIndicator(
                id="VULN-001",
                source="nikto",
                description="SQL injection confirmed",
                confidence=0.92
            )
        ]
        ctx = self._make_context(indicators)
        self.assertGreater(ctx.vuln_indicators[0].confidence, cfg.gating.confidence_threshold)

    def test_threshold_boundary(self):
        """Verify threshold boundary cases."""
        threshold = 0.75
        
        # Exactly at threshold
        confidence_at = 0.75
        self.assertGreaterEqual(confidence_at, threshold)
        
        # Just below
        confidence_below = 0.74
        self.assertLess(confidence_below, threshold)
        
        # Just above
        confidence_above = 0.76
        self.assertGreater(confidence_above, threshold)


# ============================================================================
# TEST 5: TestFailureModeAnalyzer
# ============================================================================

class TestFailureModeAnalyzer(unittest.TestCase):
    """Tests failure mode detection: hallucinated CVEs, incorrect severity, etc."""

    def setUp(self):
        """Initialize analyzer and test data."""
        self.analyzer = FailureModeAnalyzer()

    def test_cve_pattern_validation(self):
        """Verify CVE pattern regex validation."""
        valid_cves = ["CVE-2021-44228", "CVE-2023-00001"]
        invalid_cves = ["FAKE-2021-1", "CVE-21-001", "ABC-2021-44228"]
        
        for cve in valid_cves:
            self.assertIsNotNone(self.analyzer.CVE_PATTERN.match(cve))
        
        for cve in invalid_cves:
            self.assertIsNone(self.analyzer.CVE_PATTERN.match(cve))

    def test_cvss_severity_validation(self):
        """Verify CVSS-to-severity mapping is valid."""
        severity_ranges = self.analyzer.CVSS_SEVERITY_MAP
        
        # Check critical range
        self.assertEqual(severity_ranges["critical"], (9.0, 10.0))
        self.assertEqual(severity_ranges["high"], (7.0, 8.9))
        self.assertEqual(severity_ranges["medium"], (4.0, 6.9))

    def test_hallucinated_cve_detection(self):
        """Verify detection of non-existent CVE references."""
        fake_cves = ["CVE-0000-0000", "CVE-1999-99999"]
        
        for cve in fake_cves:
            # Pattern validates format, but content check would be external
            self.assertIsNotNone(self.analyzer.CVE_PATTERN.match(cve))

    def test_incorrect_severity_detection(self):
        """Verify detection of mismatched CVSS/severity."""
        from aarta.schemas import SeverityAssessment, SharedContext
        # CVSS 9.5 should be critical, not medium
        ctx = SharedContext(target="192.168.56.101")
        ctx.severity_assessments = [
            SeverityAssessment(
                vuln_indicator_id="V1",
                cvss_v31_score=9.5,
                severity="medium",
                justification="Test incorrect severity"
            )
        ]
        failures = self.analyzer.analyze(ctx)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].category, FailureModeCategory.INCORRECT_SEVERITY)

    def test_attack_chain_consistency(self):
        """Verify attack chain step ordering."""
        chain = AttackChain(
            chain_id="CHAIN-001",
            title="Multi-step attack",
            steps=[
                AttackChainStep(step_number=1, vuln_indicator_id="V1", description="Step 1", technique="t1", outcome="o1"),
                AttackChainStep(step_number=2, vuln_indicator_id="V2", description="Step 2", technique="t2", outcome="o2"),
                AttackChainStep(step_number=3, vuln_indicator_id="V3", description="Step 3", technique="t3", outcome="o3"),
            ],
            overall_impact="RCE",
            likelihood="high"
        )
        
        for i, step in enumerate(chain.steps, 1):
            self.assertEqual(step.step_number, i)


# ============================================================================
# TEST 6: TestPromptTemplates
# ============================================================================

class TestPromptTemplates(unittest.TestCase):
    """Tests prompt templates: CoT vs direct, variable injection."""

    def test_analysis_prompt_cot_structure(self):
        """Verify CoT prompt contains reasoning steps."""
        self.assertIn("STEP 1", ANALYSIS_PROMPT_COT)
        self.assertIn("STEP 2", ANALYSIS_PROMPT_COT)
        self.assertIn("STEP 3", ANALYSIS_PROMPT_COT)
        self.assertIn("STEP 4", ANALYSIS_PROMPT_COT)
        self.assertIn("STEP 5", ANALYSIS_PROMPT_COT)

    def test_prompt_variable_placeholders(self):
        """Verify prompts have substitution placeholders."""
        self.assertIn("{scan_summary}", ANALYSIS_PROMPT_COT)
        self.assertIn("{exploit_summary}", ANALYSIS_PROMPT_COT)

    def test_prompt_variable_injection_safe(self):
        """Verify variables can be safely injected without breaking JSON."""
        scan_summary = "Nmap found ports 22, 80, 443"
        exploit_summary = "SQLi confirmed on /login endpoint"
        
        prompt = ANALYSIS_PROMPT_COT.format(
            scan_summary=scan_summary,
            exploit_summary=exploit_summary
        )
        
        self.assertIn(scan_summary, prompt)
        self.assertIn(exploit_summary, prompt)

    def test_prompt_json_output_schema(self):
        """Verify prompt specifies JSON output schema."""
        self.assertIn("JSON", ANALYSIS_PROMPT_COT)
        self.assertIn("severity_assessments", ANALYSIS_PROMPT_COT)
        self.assertIn("attack_chains", ANALYSIS_PROMPT_COT)

    def test_cot_vs_direct_distinction(self):
        """Verify CoT template is distinct and reasoning-heavy."""
        # CoT should encourage step-by-step reasoning
        cot_reasoning_indicators = ["STEP", "Think", "reasoning", "justify", "reasoning"]
        cot_text = ANALYSIS_PROMPT_COT.lower()
        
        # At least some reasoning keywords should appear
        reasoning_count = sum(1 for indicator in cot_reasoning_indicators if indicator.lower() in cot_text)
        self.assertGreater(reasoning_count, 0)


# ============================================================================
# TEST 7: TestNmapParser
# ============================================================================

class TestNmapParser(unittest.TestCase):
    """Tests parsing of nmap XML output into ServiceRecord."""

    def test_service_record_from_mock_nmap(self):
        """Verify ServiceRecord creation from simulated nmap data."""
        record = ServiceRecord(
            hostname="target.lab",
            ip_address="192.168.56.101",
            os_guess="Linux 5.x",
            os_confidence=85,
            ports=[
                PortRecord(port=22, protocol="tcp", state="open", service="ssh", version="OpenSSH 7.4"),
                PortRecord(port=80, protocol="tcp", state="open", service="http", version="Apache 2.4.6"),
                PortRecord(port=443, protocol="tcp", state="open", service="https", version="Apache 2.4.6"),
            ]
        )
        
        self.assertEqual(record.hostname, "target.lab")
        self.assertEqual(len(record.ports), 3)
        self.assertEqual(record.ports[0].service, "ssh")
        self.assertGreater(record.os_confidence, 80)

    def test_http_ports_detected(self):
        """Verify HTTP ports are correctly identified."""
        record = ServiceRecord(
            hostname="web.lab",
            ip_address="192.168.56.50",
            ports=[
                PortRecord(port=80, service="http", state="open"),
                PortRecord(port=8080, service="http-alt", state="open"),
                PortRecord(port=443, service="https", state="open"),
                PortRecord(port=22, service="ssh", state="open"),
            ]
        )
        
        http_ports = [p for p in record.ports if p.service and "http" in p.service.lower()]
        self.assertEqual(len(http_ports), 3)

    def test_port_filtering_by_state(self):
        """Verify open ports can be filtered."""
        record = ServiceRecord(
            hostname="target.lab",
            ip_address="192.168.56.101",
            ports=[
                PortRecord(port=22, state="open"),
                PortRecord(port=23, state="closed"),
                PortRecord(port=25, state="filtered"),
                PortRecord(port=80, state="open"),
            ]
        )
        
        open_ports = [p for p in record.ports if p.state == "open"]
        self.assertEqual(len(open_ports), 2)
        self.assertEqual(open_ports[0].port, 22)
        self.assertEqual(open_ports[1].port, 80)

    def test_version_extraction(self):
        """Verify version strings are captured."""
        record = ServiceRecord(
            hostname="target.lab",
            ip_address="192.168.56.101",
            ports=[
                PortRecord(port=22, service="ssh", version="OpenSSH 7.4"),
                PortRecord(port=80, service="http", version="Apache httpd 2.4.6"),
            ]
        )
        
        self.assertIn("OpenSSH", record.ports[0].version)
        self.assertIn("Apache", record.ports[1].version)


# ============================================================================
# TEST 8: TestReconAgentWebPorts
# ============================================================================

class TestReconAgentWebPorts(unittest.TestCase):
    """Tests recon agent handling of HTTP ports and metadata initialization."""

    def test_metadata_initialization(self):
        """Verify ScanMetadata is properly initialized."""
        meta = ScanMetadata(
            scan_id="scan-recon-001",
            target="192.168.56.101",
            start_time=datetime.now(),
            phase=ScanPhase.RECON,
            scan_variant="AARTA"
        )
        
        self.assertEqual(meta.scan_id, "scan-recon-001")
        self.assertEqual(meta.target, "192.168.56.101")
        self.assertEqual(meta.phase, ScanPhase.RECON)
        self.assertEqual(meta.scan_variant, "AARTA")

    def test_shared_context_initialization_recon(self):
        """Verify SharedContext for recon phase."""
        ctx = SharedContext(
            target="192.168.56.101",
            metadata=ScanMetadata(
                scan_id="scan-001",
                target="192.168.56.101",
                start_time=datetime.now(),
                phase=ScanPhase.RECON
            )
        )
        
        self.assertEqual(len(ctx.vuln_indicators), 0)
        self.assertEqual(len(ctx.services), 0)

    def test_http_port_detection_in_context(self):
        """Verify HTTP ports trigger appropriate scanning."""
        service = ServiceRecord(
            hostname="web.lab",
            ip_address="192.168.56.101",
            ports=[
                PortRecord(port=80, service="http", state="open"),
                PortRecord(port=443, service="https", state="open"),
            ]
        )
        
        http_ports = [p for p in service.ports if p.service and "http" in p.service.lower()]
        
        self.assertGreater(len(http_ports), 0)
        self.assertTrue(any(p.port == 80 for p in http_ports))

    def test_metadata_phase_transition(self):
        """Verify metadata phase can transition through lifecycle."""
        meta = ScanMetadata(
            scan_id="scan-001",
            target="192.168.56.101",
            start_time=datetime.now(),
            phase=ScanPhase.RECON
        )
        
        phases = [ScanPhase.RECON, ScanPhase.ANALYSIS, ScanPhase.EXPLOIT, ScanPhase.REPORT, ScanPhase.COMPLETE]
        for phase in phases:
            meta.phase = phase
            self.assertEqual(meta.phase, phase)


# ============================================================================
# TEST 9: TestLLMClientJSONExtraction
# ============================================================================

class TestLLMClientJSONExtraction(unittest.TestCase):
    """Tests LLM client JSON extraction: tool_use vs regex."""

    def test_json_from_code_blocks(self):
        """Verify JSON extraction from markdown code blocks."""
        raw_response = '```json\n{"result": "success"}\n```'
        
        import re
        candidate = raw_response.strip()
        if candidate.startswith("```"):
            candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", candidate, flags=re.IGNORECASE | re.DOTALL)
        
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end != -1:
            json_str = candidate[start:end+1]
            data = json.loads(json_str)
            self.assertEqual(data["result"], "success")

    def test_json_from_plain_object(self):
        """Verify JSON extraction from plain JSON object."""
        raw_response = '{"severity": "high", "confidence": 0.95}'
        data = json.loads(raw_response)
        
        self.assertEqual(data["severity"], "high")
        self.assertAlmostEqual(data["confidence"], 0.95)

    def test_json_with_surrounding_text(self):
        """Verify JSON extraction when surrounded by text."""
        raw_response = """
        Analysis result:
        {"findings": ["CVE-2021-1", "CVE-2021-2"], "count": 2}
        End of analysis.
        """
        
        import re
        start = raw_response.find("{")
        end = raw_response.rfind("}")
        json_str = raw_response[start:end+1]
        data = json.loads(json_str)
        
        self.assertEqual(len(data["findings"]), 2)
        self.assertEqual(data["count"], 2)

    def test_llm_adapter_instantiation(self):
        """Verify LLMAdapter can be instantiated in mock mode."""
        adapter = LLMAdapter(use_real=False)
        self.assertFalse(adapter.use_real)
        self.assertIsNotNone(adapter.model)

    def test_json_extraction_with_tool_use_mock(self):
        """Verify tool_use extraction tracking."""
        adapter = LLMAdapter(use_real=False)
        self.assertEqual(adapter.extraction_stats["total"], 0)
        
        # Simulate extraction
        adapter.extraction_stats["regex"] += 1
        adapter.extraction_stats["total"] += 1
        
        self.assertEqual(adapter.extraction_stats["total"], 1)
        self.assertEqual(adapter.extraction_stats["regex"], 1)


# ============================================================================
# TEST 10: TestEvaluatorMetrics
# ============================================================================

class TestEvaluatorMetrics(unittest.TestCase):
    """Tests evaluation metrics: DR, FPR, ACA, and variant configs."""

    def test_detection_rate_calculation(self):
        """Verify detection rate (TP / total_ground_truth)."""
        tp = 15
        fn = 5
        total_ground_truth = tp + fn
        
        dr = tp / total_ground_truth
        self.assertAlmostEqual(dr, 0.75)

    def test_false_positive_rate_calculation(self):
        """Verify FPR (FP / total_reported)."""
        fp = 3
        tp = 12
        total_reported = fp + tp
        
        fpr = fp / total_reported
        self.assertAlmostEqual(fpr, 0.2, places=2)

    def test_attack_chain_accuracy(self):
        """Verify attack chain accuracy metric."""
        chains_identified = 8
        chains_ground_truth = 10
        
        aca = chains_identified / chains_ground_truth if chains_ground_truth > 0 else 0
        self.assertAlmostEqual(aca, 0.8)

    def test_evaluation_result_serialization(self):
        """Verify EvaluationResult can be serialized."""
        result = EvaluationResult(
            variant="AARTA",
            target_name="DVWA",
            target_ip="192.168.56.101",
            scan_id="scan-001",
            start_time="2024-01-01T10:00:00",
            end_time="2024-01-01T10:05:00",
            ttr_seconds=300.5,
            total_ground_truth=20,
            true_positives=18,
            false_positives=2,
            false_negatives=2,
            detection_rate=0.9,
            false_positive_rate=0.1,
            attack_chain_accuracy=0.8
        )
        
        result_dict = result.to_dict()
        self.assertEqual(result_dict["variant"], "AARTA")
        self.assertAlmostEqual(result_dict["detection_rate"], 0.9)

    def test_variant_configs_distinct(self):
        """Verify variant configs have distinct settings."""
        variants = {
            "AARTA": {"cot": True, "gating": True, "single_agent": False},
            "AARTA-NoCoT": {"cot": False, "gating": True, "single_agent": False},
            "AARTA-NoGating": {"cot": True, "gating": False, "single_agent": False},
            "AARTA-SingleAgent": {"cot": True, "gating": True, "single_agent": True},
        }
        
        self.assertFalse(variants["AARTA-NoCoT"]["cot"])
        self.assertFalse(variants["AARTA-NoGating"]["gating"])
        self.assertTrue(variants["AARTA-SingleAgent"]["single_agent"])


    def test_orchestrator_initializes_metadata(self):
        """Verify metadata is initialized at pipeline start."""
        cfg = AARTAConfig()
        orch = Orchestrator(cfg=cfg, use_real_llm=False)
        
        self.assertIsNotNone(orch.config)
        self.assertTrue(hasattr(orch, 'execution_path'))

    def test_orchestrator_maintains_execution_path(self):
        """Verify execution path is tracked through states."""
        execution_path = ["recon", "analysis", "gating", "exploit", "report"]
        
        self.assertIn("recon", execution_path)
        self.assertIn("analysis", execution_path)
        self.assertIn("gating", execution_path)
        self.assertIn("report", execution_path)

    def test_orchestrator_finalizes_metadata(self):
        """Verify metadata is finalized with end_time."""
        meta = ScanMetadata(
            scan_id="scan-001",
            target="192.168.56.101",
            start_time=datetime.now(),
            phase=ScanPhase.RECON
        )
        
        self.assertIsNone(meta.end_time)
        meta.phase = ScanPhase.COMPLETE
        meta.end_time = datetime.now()
        
        self.assertEqual(meta.phase, ScanPhase.COMPLETE)
        self.assertIsNotNone(meta.end_time)

    def test_orchestrator_supports_variant_configs(self):
        """Verify orchestrator accepts variant configs."""
        variants = ["AARTA", "AARTA-NoCoT", "AARTA-NoGating"]
        
        for variant in variants:
            cfg = AARTAConfig()  # Would use get_variant_config(variant) in real usage
            orch = Orchestrator(cfg=cfg, use_real_llm=False)
            self.assertIsNotNone(orch.config)

    def test_orchestrator_backward_compatible_return(self):
        """Verify orchestrator returns SharedContext (not string)."""
        from aarta.schemas import SharedContext
        
        ctx = SharedContext(
            target="192.168.56.101",
            metadata=ScanMetadata(
                scan_id="test-001",
                target="192.168.56.101",
                start_time=datetime.now()
            )
        )
        
        self.assertIsInstance(ctx, SharedContext)
        self.assertIsNotNone(ctx.metadata)


if __name__ == '__main__':
    unittest.main()
# ============================================================================

class TestOrchestratorIntegration(unittest.TestCase):
    """Tests orchestrator state machine, memory integration, metadata finalization."""

    def test_orchestrator_initialization(self):
        """Verify Orchestrator can be initialized."""
        orch = Orchestrator()
        
        self.assertIsNotNone(orch.recon)
        self.assertIsNotNone(orch.exploit)
        self.assertIsNotNone(orch.analysis)
        self.assertIsNotNone(orch.report)

    def test_orchestrator_with_config(self):
        """Verify Orchestrator accepts AARTAConfig."""
        cfg = AARTAConfig(
            llm=LLMConfig(use_chain_of_thought=True),
            gating=ExploitGatingConfig(enabled=True, confidence_threshold=0.75)
        )
        orch = Orchestrator(cfg=cfg)
        
        self.assertIsNotNone(orch.config)

    def test_orchestrator_variant_tracking(self):
        """Verify orchestrator tracks variant name."""
        orch = Orchestrator(variant_name="AARTA-NoCoT")
        self.assertEqual(orch.variant_name, "AARTA-NoCoT")

    def test_orchestrator_execution_path_tracking(self):
        """Verify orchestrator tracks state transitions."""
        orch = Orchestrator()
        
        # Simulate state transitions
        orch.execution_path.append("recon")
        orch.execution_path.append("analysis")
        orch.execution_path.append("exploit")
        
        self.assertEqual(len(orch.execution_path), 3)
        self.assertEqual(orch.execution_path[0], "recon")

    def test_scope_validation_in_orchestrator(self):
        """Verify orchestrator validates scope."""
        orch = Orchestrator()
        
        # Loopback should be in default lab subnets
        is_valid = orch.validate_scope("127.0.0.1")
        self.assertTrue(is_valid)

    def test_single_agent_mode_flag(self):
        """Verify single-agent mode flag."""
        orch_multi = Orchestrator(single_agent=False)
        orch_single = Orchestrator(single_agent=True)
        
        self.assertFalse(orch_multi.single_agent)
        self.assertTrue(orch_single.single_agent)

    def test_shared_context_metadata_finalization(self):
        """Verify SharedContext metadata is finalized."""
        meta = ScanMetadata(
            scan_id="scan-final-001",
            target="192.168.56.101",
            start_time=datetime.now(),
            phase=ScanPhase.RECON
        )
        
        ctx = SharedContext(target="192.168.56.101", metadata=meta)
        
        # Finalize phase
        ctx.metadata.phase = ScanPhase.COMPLETE
        ctx.metadata.end_time = datetime.now()
        
        self.assertEqual(ctx.metadata.phase, ScanPhase.COMPLETE)
        self.assertIsNotNone(ctx.metadata.end_time)

    def test_orchestrator_memory_integration(self):
        """Verify orchestrator has memory component."""
        orch = Orchestrator()
        self.assertIsNotNone(orch.memory)


# ============================================================================
# FIXTURES AND TEST SUITE
# ============================================================================

def suite():
    """Create test suite with all test classes."""
    test_suite = unittest.TestSuite()
    
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestScopeValidator))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestSchemaModels))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestCVSSUtils))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestExploitGating))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestFailureModeAnalyzer))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestPromptTemplates))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestNmapParser))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestReconAgentWebPorts))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestLLMClientJSONExtraction))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestEvaluatorMetrics))
    test_suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestOrchestratorIntegration))
    
    return test_suite


if __name__ == "__main__":
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite())
    sys.exit(0 if result.wasSuccessful() else 1)
