from pathlib import Path
from typing import Callable, Dict, List, Optional
from datetime import datetime
import re

from .schemas import SharedContext, ScanMetadata, ScanPhase
from .agents.recon import ReconAgent
from .agents.exploit import ExploitAgent
from .agents.analysis import AnalysisAgent
from .agents.report import ReportAgent
from .core.memory import ScanMemory
from .logging_utils import setup_logging
from . import config
from .core.scope_validator import ScopeValidationError, validate_scope


class Orchestrator:
    def __init__(self, cfg: Optional["config.AARTAConfig"] = None, confidence_threshold: float = None, use_real_llm: bool = False, use_cot: bool = True, gate_exploits: bool = True, single_agent: bool = False, variant_name: Optional[str] = None):
        """
        Initialize orchestrator with optional rich AARTAConfig.
        Falls back to simple parameter overrides if config not provided.
        """
        self.logger = setup_logging(Path(__file__).resolve().parent / "aarta.log")
        self.config = cfg or config.AARTAConfig()
        
        # Extract config settings (prioritize explicit params over config file)
        if confidence_threshold is None:
            confidence_threshold = getattr(self.config.gating, 'confidence_threshold', config.CONFIDENCE_THRESHOLD)
        if use_cot is True:  # Check if not explicitly overridden
            use_cot = getattr(self.config.llm, 'use_chain_of_thought', True)
        if gate_exploits is True:  # Check if not explicitly overridden
            gate_exploits = getattr(self.config.gating, 'enabled', True)
        
        self.recon = ReconAgent()
        self.exploit = ExploitAgent(threshold=confidence_threshold, gate_exploits=gate_exploits)
        self.analysis = AnalysisAgent(use_cot=use_cot, use_real=use_real_llm)
        self.report = ReportAgent()
        self.single_agent = single_agent
        self.variant_name = variant_name
        self.execution_path = []  # Track state machine transitions for debugging/ablation
        self.memory = ScanMemory(
            db_path=self.config.memory.db_path,
            in_memory=self.config.memory.in_memory,
        )  # Initialize scan memory (SQLite-backed)

    def validate_scope(self, target: str) -> bool:
        try:
            validate_scope(target, self.config.lab)
            return True
        except ScopeValidationError:
            return False

    def _state_recon(self, ctx: SharedContext, mode: str) -> tuple[SharedContext, List[str]]:
        """Recon state: run network scan."""
        ctx = self.recon.run(ctx, mode=mode)
        # Next state depends on single_agent flag
        return ctx, ["analysis", "report"] if not self.single_agent else ["exploit"]

    def _state_analysis(self, ctx: SharedContext, mode: str) -> tuple[SharedContext, List[str]]:
        """Analysis state: synthesize attack chains."""
        if self.single_agent:
            # Skip analysis in single-agent mode
            return ctx, ["report"]
        ctx = self.analysis.run(ctx)
        # Next state: gating (to decide if rescan needed)
        return ctx, ["gating"]

    def _state_gating(self, ctx: SharedContext, mode: str) -> tuple[SharedContext, List[str]]:
        """Gating state: decide if confidence warrants rescan."""
        # Check if any attack chain has high confidence
        rescan_needed = any(ac.confidence >= 0.9 for ac in ctx.attack_chains)
        # Avoid infinite loop by only rescanning if recon has not been run multiple times
        if rescan_needed and self.execution_path.count("recon") < 2:
            self.logger.debug("Gating: high-confidence chain detected; triggering rescan")
            return ctx, ["recon"]  # Rescan
        # Otherwise proceed to exploit
        return ctx, ["exploit"]

    def _state_exploit(self, ctx: SharedContext, mode: str) -> tuple[SharedContext, List[str]]:
        """Exploit state: verify vulnerabilities."""
        ctx = self.exploit.run(ctx, mode=mode)
        # Next state: post-analysis (if not single-agent)
        return ctx, ["analysis_post"] if not self.single_agent else ["report"]

    def _state_analysis_post(self, ctx: SharedContext, mode: str) -> tuple[SharedContext, List[str]]:
        """Analysis post-exploit state: re-analyze with exploit results."""
        ctx = self.analysis.run(ctx)
        return ctx, ["report"]

    def _state_report(self, ctx: SharedContext, mode: str, out_json: str | None = None, out_pdf: str | None = None) -> tuple[SharedContext, List[str]]:
        """Report state: generate output."""
        self.report.run(ctx, out_json=out_json, out_pdf=out_pdf)
        # Terminal state
        return ctx, []

    def run_pipeline(
        self,
        target: str,
        mode: str = "mock",
        scenario_id: Optional[str] = None,
        out_json: Optional[str] = None,
        out_pdf: Optional[str] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
    ) -> SharedContext:
        """
        Execute pipeline as state machine graph.
        States: recon -> analysis -> gating -> exploit -> analysis_post -> report
        Integrates scan memory: reads prior scans, computes delta, writes results.
        Returns enriched SharedContext with metadata and execution path.
        """
        self.logger.info("Starting pipeline target=%s mode=%s scenario=%s variant=%s", target, mode, scenario_id, self.variant_name or "default")
        if mode not in {"mock", "real"}:
            raise ValueError("mode must be 'mock' or 'real'.")
        if mode == "real" and scenario_id:
            raise ValueError("Bundled scenario IDs are available in mock mode only.")
        if mode == "real" and not config.ALLOW_REAL_TOOLS:
            raise PermissionError(
                "Real security tools are disabled. Set AARTA_ALLOW_REAL_TOOLS=1 only for an authorized lab, "
                "and configure AARTA_ALLOWED_SUBNETS with its exact CIDR allowlist."
            )
        if not self.validate_scope(target):
            self.logger.warning("Scope validation rejected target=%s", target)
            raise PermissionError("Target is invalid or outside the configured authorized lab allowlist. Aborting.")

        ctx = SharedContext(target=target, scenario_id=scenario_id, variant_name=self.variant_name)
        
        # Initialize metadata (Phase 1 enrichment)
        try:
            from .utils.helpers import new_scan_id
            scan_id = new_scan_id()
        except (ImportError, Exception):
            scan_id = f"scan-{scenario_id or 'adhoc'}"
        
        ctx.metadata = ScanMetadata(
            scan_id=scan_id,
            target=target,
            start_time=datetime.utcnow(),
            phase=ScanPhase.RECON,
            scan_variant=self.variant_name,
            notes=f"mode={mode}",
        )
        
        self.execution_path = []

        # Determine memory key: use target IP or hash of scenario ID
        memory_key = target if mode == "real" else self.memory.hash_scenario_id(scenario_id or "default")
        
        # Define state graph: state_name -> (state_fn, next_state_candidates)
        state_functions: Dict[str, Callable] = {
            "recon": lambda: self._state_recon(ctx, mode),
            "analysis": lambda: self._state_analysis(ctx, mode),
            "gating": lambda: self._state_gating(ctx, mode),
            "exploit": lambda: self._state_exploit(ctx, mode),
            "analysis_post": lambda: self._state_analysis_post(ctx, mode),
            "report": lambda: self._state_report(ctx, mode, out_json=out_json, out_pdf=out_pdf),
        }

        # Execute state machine
        current_state = "recon"
        while current_state:
            self.execution_path.append(current_state)
            ctx.execution_path = list(self.execution_path)
            self.logger.debug("State: %s", current_state)
            if progress_callback:
                progress_callback(current_state)

            if current_state not in state_functions:
                self.logger.error("Unknown state: %s", current_state)
                break

            # Execute state function and get next state candidates
            ctx, next_states = state_functions[current_state]()

            # After recon: compute delta from prior scans
            if current_state == "recon":
                cve_ids = [
                    cve_id
                    for v in ctx.vuln_indicators
                    for cve_id in [v.cve_id or v.id]
                    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id, re.IGNORECASE)
                ]
                delta = self.memory.compute_delta(memory_key, cve_ids)
                delta["memory_key"] = memory_key
                ctx.scan_delta = delta
                # --- Memory→RAG wiring bridge ---
                # Read full prior scan record (CVE list + CVSS scores) and store
                # it in scan_delta so AnalysisAgent._build_rag_context() can call
                # rag.add_memory_finding() for every prior CVE, feeding historical
                # context into the CoT prompt on every analysis pass.
                prior_record = self.memory.read_prior_scan(memory_key)
                if prior_record:
                    ctx.scan_delta["prior_cve_details"] = prior_record
                self.logger.info(
                    "Memory delta for %s: %d new CVEs, %d removed, prior scan: %s",
                    memory_key,
                    len(delta["new_cves"]),
                    len(delta["removed_cves"]),
                    delta["prior_scan_date"]
                )
                if ctx.abort:
                    next_states = ["report"]

            # After final analysis: write scan to memory
            if current_state == "analysis_post":
                cve_ids = [
                    cve_id
                    for v in ctx.vuln_indicators
                    for cve_id in [v.cve_id or v.id]
                    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id, re.IGNORECASE)
                ]
                cvss_scores = {}
                for sa in ctx.severity_assessments:
                    cve_id = sa.vuln_id or sa.vuln_indicator_id
                    if cve_id in cve_ids and sa.cvss_base is not None:
                        cvss_scores[cve_id] = sa.cvss_base
                
                scan_date = datetime.now().strftime("%Y-%m-%d")
                self.memory.write_scan(memory_key, scan_date, cve_ids, cvss_scores)
                self.logger.info("Wrote scan to memory for %s: %d CVEs", memory_key, len(cve_ids))

            # Transition: take first available next state (for now, deterministic)
            # In future, could use edge conditions to choose among next_states
            current_state = next_states[0] if next_states else None

        # Finalize metadata
        if ctx.metadata:
            ctx.metadata.phase = ScanPhase.ERROR if ctx.abort else ScanPhase.COMPLETE
            ctx.metadata.end_time = datetime.utcnow()

        self.logger.info("Completed pipeline target=%s execution_path=%s", target, " -> ".join(self.execution_path))
        ctx.execution_path = self.execution_path
        return ctx
    
    def get_execution_path(self) -> str:
        """Return the execution trace for ablation studies."""
        return " -> ".join(self.execution_path)
