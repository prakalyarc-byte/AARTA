from pathlib import Path
import re

from ..schemas import SharedContext, ScanPhase
from ..llm.adapter import LLMAdapter
from ..core.rag import RAGContext
from ..logging_utils import setup_logging


class AnalysisAgent:
    def __init__(self, use_cot: bool = True, use_real: bool = False):
        self.use_cot = use_cot
        self.adapter = LLMAdapter(use_real=use_real)
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    def _build_rag_context(self, ctx: SharedContext) -> RAGContext:
        """
        Build RAG context from vulnerabilities in shared context.
        Populates with mock NVD data (in basic version).
        """
        rag = RAGContext()
        
        # Only CVE-backed scanner observations can enter the NVD evidence cache.
        for vuln in ctx.vuln_indicators:
            if vuln.cve_id and vuln.cvss_score is not None:
                rag.add_nvd_record(
                    cve_id=vuln.cve_id,
                    cvss=vuln.cvss_score,
                    description=vuln.description or "",
                    references=[f"https://nvd.nist.gov/vuln/detail/{vuln.cve_id}"],
                )
        
        # Add memory findings if delta exists — use full prior_cve_details when
        # available (populated by the orchestrator memory→RAG wiring bridge) so
        # that every historical CVE is injected into the RAG context and appears
        # in the CoT prompt, not just CVEs that are "new" this run.
        if ctx.scan_delta and ctx.scan_delta.get("prior_scan_date"):
            prior_date = ctx.scan_delta["prior_scan_date"]
            target_ip = ctx.scan_delta.get("memory_key", ctx.target)
            prior_details = ctx.scan_delta.get("prior_cve_details")
            if prior_details:
                # Full prior scan available — seed RAG with real CVSS from SQLite
                prior_cvss_map = prior_details.get("cvss_scores", {})
                for cve_id in prior_details.get("cve_list", []):
                    cvss = prior_cvss_map.get(cve_id, 5.5)
                    # Use description from current vuln_indicators if the CVE
                    # reappears this scan; otherwise use a generic label.
                    desc = next(
                        (v.description or f"Prior finding: {cve_id}"
                         for v in ctx.vuln_indicators if v.id == cve_id),
                        f"Historical CVE from prior scan on {prior_date}: {cve_id}",
                    )
                    rag.add_memory_finding(
                        target_ip=target_ip,
                        cve_id=cve_id,
                        cvss=cvss,
                        description=desc,
                        date=prior_date,
                    )
            else:
                # Fallback: only new_cves available (no prior_cve_details yet)
                for cve_id in ctx.scan_delta.get("new_cves", []):
                    for vuln in ctx.vuln_indicators:
                        if vuln.id == cve_id:
                            rag.add_memory_finding(
                                target_ip=target_ip,
                                cve_id=cve_id,
                                cvss=5.5,
                                description=f"Similar finding: {vuln.description}",
                                date=prior_date,
                            )
                            break
        
        return rag

    def _extract_cves_from_gaps(self, gaps: list, ctx: SharedContext) -> list:
        """
        Extract CVE IDs from gap descriptions and context.
        Identifies which CVEs need additional NVD evidence.
        
        Args:
            gaps: List of gap descriptions from analysis
            ctx: SharedContext with vulnerability indicators
            
        Returns:
            List of CVE IDs that need evidence gathering
        """
        cves_to_enrich = []
        
        # Scan gaps for CVE mentions (e.g., "CVE-2024-1234")
        cve_pattern = r"CVE-\d{4}-\d{4,}"
        for gap in gaps:
            matches = re.findall(cve_pattern, gap, re.IGNORECASE)
            cves_to_enrich.extend(matches)
        
        # Also include any vulnerabilities not yet enriched in RAG
        for vuln in ctx.vuln_indicators:
            candidate = vuln.cve_id or vuln.id
            if re.fullmatch(cve_pattern, candidate, re.IGNORECASE):
                cves_to_enrich.append(candidate.upper())
        
        return list(set(cves_to_enrich))  # Remove duplicates

    def _enrich_rag_with_nvd(self, rag: RAGContext, cve_ids: list) -> RAGContext:
        """
        Enrich RAG context with more detailed NVD data.
        In real mode, queries actual NVD API.
        In mock mode, enhances with detailed descriptions.
        
        Args:
            rag: Existing RAGContext to enhance
            cve_ids: List of CVE IDs to enrich
            
        Returns:
            Enhanced RAGContext
        """
        for cve_id in cve_ids:
            # Try to use real NVD tool first
            try:
                if not self.adapter.use_real:
                    continue
                from ..tools.nvd_tool import lookup_cve, check_exploit_db
                
                nvd_data = lookup_cve(cve_id)
                score = nvd_data.get("cvss_v31_score") if nvd_data else None
                if nvd_data and score is not None:
                    rag.add_nvd_record(
                        cve_id=cve_id,
                        cvss=score,
                        description=nvd_data.get("description", ""),
                        references=nvd_data.get("references", [])
                    )
                    
                    # Also check ExploitDB
                    exploit_info = check_exploit_db(cve_id)
                    if exploit_info.get("has_poc"):
                        self.logger.info("Found PoC in ExploitDB for %s: %s", cve_id, exploit_info.get("poc_url"))
                    
                    self.logger.debug("Enriched RAG with real NVD data for %s", cve_id)
                    continue
            except (ImportError, Exception) as e:
                self.logger.debug("Real NVD unavailable: %s. Using mock enrichment.", e)
            
            # Missing external data stays missing; do not invent CVSS or CVE metadata.
            self.logger.debug("No verified NVD record available for %s", cve_id)
        
        return rag

    def run(self, ctx: SharedContext) -> SharedContext:
        """
        Execute Analysis Agent with ReAct loop:
        1. Perform initial analysis
        2. Identify evidence gaps
        3. Gather external knowledge (NVD)
        4. Re-analyze with enriched context
        """
        # Update metadata phase
        if ctx.metadata:
            ctx.metadata.phase = ScanPhase.ANALYSIS
        self.logger.info("Analysis started target=%s scenario=%s cot=%s (ReAct loop)", ctx.target, ctx.scenario_id or "ad-hoc", self.use_cot)
        
        # === PHASE 1: Initial Analysis ===
        rag = self._build_rag_context(ctx)
        initial_analysis = self.adapter.analyze(ctx, use_cot=self.use_cot, rag=rag)
        initial_gaps = initial_analysis.get("gaps", [])
        
        self.logger.debug("Initial analysis complete: %d gaps identified", len(initial_gaps))
        
        # === PHASE 2: Identify Missing Evidence (ReAct - Reason) ===
        missing_cves = self._extract_cves_from_gaps(initial_gaps, ctx)
        self.logger.debug("Extracted %d CVEs from gaps for evidence gathering", len(missing_cves))
        
        # === PHASE 3: Gather External Knowledge (ReAct - Act) ===
        if missing_cves:
            rag = self._enrich_rag_with_nvd(rag, missing_cves)
            self.logger.info("Enriched RAG context with %d CVE records", len(missing_cves))
        
        # === PHASE 4: Re-analyze with Enriched Context (ReAct - Observe & Reason Again) ===
        enriched_analysis = self.adapter.analyze(ctx, use_cot=self.use_cot, rag=rag)
        
        # Store final results
        ctx.attack_chains = enriched_analysis.get("attack_chains", [])
        ctx.severity_assessments = enriched_analysis.get("severity_assessments", [])
        ctx.explanations = enriched_analysis.get("explanations", [])
        ctx.gaps = enriched_analysis.get("gaps", [])
        
        self.logger.info(
            "Analysis completed (ReAct loop) chains=%d severities=%d gaps=%d (reduced from %d)",
            len(ctx.attack_chains),
            len(ctx.severity_assessments),
            len(ctx.gaps),
            len(initial_gaps)
        )
        
        return ctx
