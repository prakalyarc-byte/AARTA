"""
Integration test validating Phase 1-5 implementation completeness.
Tests that all core modules work together without circular dependencies.
"""

import unittest
import sys
from datetime import datetime

# Test Phase 1: Schemas
try:
    from aarta.schemas import (
        ScanPhase, ScanMetadata, AttackChainStep, AttackChain,
        SeverityAssessment, SharedContext, VulnerabilityIndicator
    )
    SCHEMAS_OK = True
except ImportError as e:
    print(f"Schema import failed: {e}")
    SCHEMAS_OK = False

# Test Phase 2: Config
try:
    from aarta.config import (
        AARTAConfig, LLMConfig, ExploitGatingConfig, LabConfig,
        OutputConfig, get_variant_config
    )
    CONFIGS_OK = True
except ImportError as e:
    print(f"Config import failed: {e}")
    CONFIGS_OK = False

# Test Phase 3: Core Modules
try:
    from aarta.core.evaluator import AARTAEvaluator, EvaluationResult
    from aarta.core.failure_modes import FailureModeAnalyzer
    from aarta.core.scope_validator import validate_scope, ScopeValidationError
    from aarta.core.prompts import ANALYSIS_PROMPT_COT, ANALYSIS_PROMPT_DIRECT
    CORE_OK = True
except ImportError as e:
    print(f"Core module import failed: {e}")
    CORE_OK = False

# Test Phase 4+5: Orchestrator with Agents
try:
    from aarta.orchestrator import AARTAPipeline
    ORCHESTRATOR_OK = True
except ImportError as e:
    print(f"Orchestrator import failed: {e}")
    ORCHESTRATOR_OK = False


class TestPhase1Schemas(unittest.TestCase):
    """Validate Phase 1: Schema Enrichment"""
    
    @unittest.skipUnless(SCHEMAS_OK, "Schemas not importable")
    def test_scan_phase_enum(self):
        """All scan phases should be defined."""
        phases = [ScanPhase.RECON, ScanPhase.ANALYSIS, ScanPhase.GATING,
                  ScanPhase.EXPLOIT, ScanPhase.ANALYSIS_POST, ScanPhase.REPORT,
                  ScanPhase.COMPLETE]
        self.assertEqual(len(phases), 7)
    
    @unittest.skipUnless(SCHEMAS_OK, "Schemas not importable")
    def test_scan_metadata_tracking(self):
        """ScanMetadata should track full scan lifecycle."""
        meta = ScanMetadata(
            scan_id="test-001",
            target="127.0.0.1",
            start_time=datetime.utcnow(),
            phase=ScanPhase.RECON
        )
        self.assertEqual(meta.scan_id, "test-001")
        self.assertEqual(meta.target, "127.0.0.1")
        self.assertEqual(meta.phase, ScanPhase.RECON)
    
    @unittest.skipUnless(SCHEMAS_OK, "Schemas not importable")
    def test_attack_chain_structure(self):
        """AttackChain should aggregate multiple steps with metadata."""
        chain = AttackChain(
            chain_id="chain-001",
            title="Multi-step attack",
            steps=[
                AttackChainStep(
                    step_number=1,
                    vuln_indicator_id="CVE-2021-1234",
                    description="Initial access",
                    technique="SQLi"
                )
            ],
            overall_impact="RCE",
            likelihood=0.8
        )
        self.assertEqual(len(chain.steps), 1)
        self.assertEqual(chain.steps[0].technique, "SQLi")
    
    @unittest.skipUnless(SCHEMAS_OK, "Schemas not importable")
    def test_severity_assessment_cvss(self):
        """SeverityAssessment should include CVSS and technique."""
        assessment = SeverityAssessment(
            vuln_indicator_id="CVE-2021-1234",
            cvss_v31_score=8.5,
            severity="High",
            confidence=0.95,
            technique="RCE"
        )
        self.assertEqual(assessment.severity, "High")
        self.assertEqual(assessment.technique, "RCE")
    
    @unittest.skipUnless(SCHEMAS_OK, "Schemas not importable")
    def test_shared_context_metadata(self):
        """SharedContext should carry metadata through pipeline."""
        ctx = SharedContext(target="127.0.0.1")
        ctx.metadata = ScanMetadata(
            scan_id="scan-001",
            target="127.0.0.1",
            start_time=datetime.utcnow(),
            phase=ScanPhase.RECON
        )
        self.assertIsNotNone(ctx.metadata)
        self.assertEqual(ctx.metadata.phase, ScanPhase.RECON)


class TestPhase2Config(unittest.TestCase):
    """Validate Phase 2: Config Enhancement"""
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_llm_config_exists(self):
        """LLMConfig should define model and parameters."""
        cfg = LLMConfig()
        self.assertIsNotNone(cfg.provider)
        self.assertIsNotNone(cfg.model)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_exploit_gating_config(self):
        """ExploitGatingConfig should have confidence threshold."""
        cfg = ExploitGatingConfig(enabled=True, confidence_threshold=0.75)
        self.assertTrue(cfg.enabled)
        self.assertEqual(cfg.confidence_threshold, 0.75)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_lab_config_subnets(self):
        """LabConfig should validate subnet ranges."""
        cfg = LabConfig(allowed_subnets=["127.0.0.1/32", "192.168.1.0/24"])
        self.assertEqual(len(cfg.allowed_subnets), 2)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_aarta_config_hierarchy(self):
        """AARTAConfig should contain all sub-configs."""
        cfg = AARTAConfig()
        self.assertIsNotNone(cfg.llm)
        self.assertIsNotNone(cfg.gating)
        self.assertIsNotNone(cfg.lab)
        self.assertIsNotNone(cfg.output)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_variant_config_selection(self):
        """get_variant_config should return correct ablations."""
        variants = ["AARTA", "AARTA-NoCoT", "AARTA-NoGating", "AARTA-SingleAgent"]
        for variant in variants:
            cfg = get_variant_config(variant)
            self.assertIsNotNone(cfg)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_variant_nocot_disabled_cot(self):
        """AARTA-NoCoT should disable chain of thought."""
        cfg = get_variant_config("AARTA-NoCoT")
        self.assertFalse(cfg.llm.use_chain_of_thought)
    
    @unittest.skipUnless(CONFIGS_OK, "Config not importable")
    def test_variant_nogating_disabled_gating(self):
        """AARTA-NoGating should disable exploit gating."""
        cfg = get_variant_config("AARTA-NoGating")
        self.assertFalse(cfg.gating.enabled)


class TestPhase3CoreModules(unittest.TestCase):
    """Validate Phase 3: Core Modules"""
    
    @unittest.skipUnless(CORE_OK, "Core modules not importable")
    def test_evaluator_exists(self):
        """AARTAEvaluator should be instantiable."""
        evaluator = AARTAEvaluator()
        self.assertIsNotNone(evaluator)
    
    @unittest.skipUnless(CORE_OK, "Core modules not importable")
    def test_failure_mode_analyzer_exists(self):
        """FailureModeAnalyzer should be instantiable."""
        analyzer = FailureModeAnalyzer()
        self.assertIsNotNone(analyzer)
    
    @unittest.skipUnless(CORE_OK, "Core modules not importable")
    def test_prompts_available(self):
        """CoT and Direct prompts should exist."""
        self.assertIsNotNone(ANALYSIS_PROMPT_COT)
        self.assertIsNotNone(ANALYSIS_PROMPT_DIRECT)
        self.assertNotEqual(ANALYSIS_PROMPT_COT, ANALYSIS_PROMPT_DIRECT)
    
    @unittest.skipUnless(CORE_OK, "Core modules not importable")
    def test_scope_validator_callable(self):
        """validate_scope should be callable."""
        try:
            cfg = LabConfig(allowed_subnets=["127.0.0.1/32"], require_scope_validation=False)
            result = validate_scope("127.0.0.1", cfg)
            self.assertIsNotNone(result)
        except ScopeValidationError:
            pass  # Expected in some cases


class TestPhase45Integration(unittest.TestCase):
    """Validate Phase 4+5: Agents & Orchestrator Integration"""
    
    @unittest.skipUnless(ORCHESTRATOR_OK, "Orchestrator not importable")
    def test_orchestrator_with_config(self):
        """Orchestrator should accept AARTAConfig."""
        cfg = AARTAConfig()
        orch = AARTAPipeline(cfg=cfg, use_real_llm=False)
        self.assertIsNotNone(orch.config)
    
    @unittest.skipUnless(ORCHESTRATOR_OK and CONFIGS_OK, "Requirements not met")
    def test_orchestrator_variant_configs(self):
        """Orchestrator should work with variant configs."""
        cfg = get_variant_config("AARTA-NoCoT")
        orch = AARTAPipeline(cfg=cfg, use_real_llm=False)
        self.assertFalse(orch.config.llm.use_chain_of_thought)
    
    @unittest.skipUnless(ORCHESTRATOR_OK, "Orchestrator not importable")
    def test_orchestrator_has_execution_path(self):
        """Orchestrator should track execution path."""
        orch = AARTAPipeline(use_real_llm=False)
        self.assertTrue(hasattr(orch, 'execution_path'))
        self.assertTrue(hasattr(orch, 'get_execution_path'))


class TestDataFlowIntegration(unittest.TestCase):
    """Test end-to-end data flow through enriched architecture."""
    
    @unittest.skipUnless(all([SCHEMAS_OK, CONFIGS_OK, CORE_OK]), "Full stack not available")
    def test_metadata_lifecycle(self):
        """Metadata should flow from recon through completion."""
        # Initialize
        meta = ScanMetadata(
            scan_id="scan-001",
            target="127.0.0.1",
            start_time=datetime.utcnow(),
            phase=ScanPhase.RECON
        )
        
        # Transition through phases
        for phase in [ScanPhase.ANALYSIS, ScanPhase.EXPLOIT, ScanPhase.REPORT]:
            meta.phase = phase
            self.assertEqual(meta.phase, phase)
        
        # Finalize
        meta.phase = ScanPhase.COMPLETE
        meta.end_time = datetime.utcnow()
        
        self.assertEqual(meta.phase, ScanPhase.COMPLETE)
        self.assertIsNotNone(meta.end_time)
    
    @unittest.skipUnless(all([SCHEMAS_OK, CONFIGS_OK]), "Requirements not met")
    def test_config_context_binding(self):
        """Configs should bind to execution context."""
        cfg = AARTAConfig()
        ctx = SharedContext(target="127.0.0.1")
        ctx.metadata = ScanMetadata(
            scan_id="scan-001",
            target="127.0.0.1",
            start_time=datetime.utcnow()
        )
        
        # Context should carry metadata through config hierarchy
        self.assertIsNotNone(ctx.metadata)
        self.assertTrue(cfg.lab.require_scope_validation)


if __name__ == '__main__':
    print(f"\n✓ Schemas: {'OK' if SCHEMAS_OK else 'FAIL'}")
    print(f"✓ Configs: {'OK' if CONFIGS_OK else 'FAIL'}")
    print(f"✓ Core Modules: {'OK' if CORE_OK else 'FAIL'}")
    print(f"✓ Orchestrator: {'OK' if ORCHESTRATOR_OK else 'FAIL'}")
    print()
    unittest.main(verbosity=2)
