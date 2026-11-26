"""
RAG Pattern: Retrieve-Augment-Generate for knowledge-enhanced attack analysis.
Implements multi-source retrieval: NVD -> ExploitDB -> Memory DB
"""

from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass


@dataclass
class Evidence:
    """Single piece of evidence for a vulnerability."""
    source: str  # "nvd", "exploitdb", "memory"
    cvss: float
    description: str
    date: Optional[str] = None  # For historical findings
    relevance: float = 1.0  # 0-1 ranking score


class RAGContext:
    """Manages retrieval and injection of external knowledge into prompts."""

    def __init__(self):
        """Initialize RAG context with empty knowledge base."""
        self.nvd_cache: Dict[str, Dict] = {}  # {cve_id: {cvss, description, references}}
        self.exploitdb_cache: Dict[str, Dict] = {}  # {cve_id: {description, PoC_ref}}
        self.memory_findings: Dict[str, List[Dict]] = {}  # {target_ip: [{date, cve_id, cvss, description}]}

    def add_nvd_record(
        self,
        cve_id: str,
        cvss: float,
        description: str,
        references: Optional[List[str]] = None
    ) -> None:
        """
        Add NVD (current) vulnerability record to knowledge base.
        
        Args:
            cve_id: CVE identifier (e.g., "CVE-2024-1234")
            cvss: CVSS base score (0-10)
            description: CVE description
            references: Optional list of reference URLs
        """
        self.nvd_cache[cve_id] = {
            "cvss": cvss,
            "description": description,
            "references": references or [],
        }

    def add_exploitdb_record(
        self,
        cve_id: str,
        description: str,
        poc_ref: Optional[str] = None
    ) -> None:
        """
        Add ExploitDB (current) exploit record to knowledge base.
        
        Args:
            cve_id: CVE identifier
            description: Exploit description
            poc_ref: Optional PoC reference URL
        """
        self.exploitdb_cache[cve_id] = {
            "description": description,
            "poc_ref": poc_ref,
        }

    def add_memory_finding(
        self,
        target_ip: str,
        cve_id: str,
        cvss: float,
        description: str,
        date: str
    ) -> None:
        """
        Add historical finding (from memory DB) to knowledge base.
        
        Args:
            target_ip: Target IP this finding is associated with
            cve_id: CVE identifier
            cvss: CVSS base score
            description: CVE description
            date: Date of prior scan (ISO format YYYY-MM-DD)
        """
        if target_ip not in self.memory_findings:
            self.memory_findings[target_ip] = []
        
        self.memory_findings[target_ip].append({
            "cve_id": cve_id,
            "cvss": cvss,
            "description": description,
            "date": date,
        })

    def retrieve_evidence(
        self,
        vuln_id: str,
        target_ip: Optional[str] = None,
        top_k: int = 3
    ) -> List[Evidence]:
        """
        Retrieve ranked evidence for a vulnerability using multi-source retrieval hierarchy.
        
        Retrieval order:
        1. Current NVD record
        2. ExploitDB summary (if available)
        3. Historical similar findings from memory (description similarity)
        
        Args:
            vuln_id: Vulnerability ID (CVE or custom identifier)
            target_ip: Optional target IP for historical lookups
            top_k: Return top K evidence items
            
        Returns:
            List of Evidence objects ranked by relevance
        """
        evidence: List[Evidence] = []

        # 1. Try NVD (highest priority)
        if vuln_id in self.nvd_cache:
            nvd = self.nvd_cache[vuln_id]
            evidence.append(Evidence(
                source="nvd",
                cvss=nvd["cvss"],
                description=nvd["description"],
                relevance=1.0  # Current NVD is most relevant
            ))

        # 2. Try ExploitDB (if available)
        if vuln_id in self.exploitdb_cache:
            edb = self.exploitdb_cache[vuln_id]
            evidence.append(Evidence(
                source="exploitdb",
                cvss=0.0,  # ExploitDB doesn't provide CVSS
                description=edb["description"],
                relevance=0.9
            ))

        # 3. Try historical findings from memory (description-based similarity)
        if target_ip and target_ip in self.memory_findings:
            prior_findings = self.memory_findings[target_ip]
            
            # Simple keyword matching: find findings with overlapping descriptions
            for finding in prior_findings:
                similarity = self._compute_description_similarity(
                    vuln_id,
                    finding["description"]
                )
                if similarity > 0.3:  # Threshold for relevance
                    evidence.append(Evidence(
                        source="memory",
                        cvss=finding["cvss"],
                        description=finding["description"],
                        date=finding["date"],
                        relevance=similarity
                    ))

        # Sort by relevance (descending) and return top K
        evidence.sort(key=lambda e: e.relevance, reverse=True)
        return evidence[:top_k]

    def format_evidence_for_prompt(
        self,
        vuln_id: str,
        target_ip: Optional[str] = None,
        top_k: int = 3
    ) -> str:
        """
        Format retrieved evidence as a readable prompt section.
        
        Args:
            vuln_id: Vulnerability ID
            target_ip: Optional target IP for historical lookups
            top_k: Number of evidence items to include
            
        Returns:
            Formatted string suitable for injection into LLM prompt
        """
        evidence_list = self.retrieve_evidence(vuln_id, target_ip, top_k)
        
        if not evidence_list:
            return f"No external knowledge found for {vuln_id}"

        lines = [f"Evidence for {vuln_id}:"]
        for i, evidence in enumerate(evidence_list, 1):
            if evidence.source == "nvd":
                lines.append(
                    f"  • NVD (current): CVSS {evidence.cvss} - {evidence.description[:100]}"
                )
            elif evidence.source == "exploitdb":
                lines.append(
                    f"  • ExploitDB: {evidence.description[:100]}"
                )
            elif evidence.source == "memory":
                lines.append(
                    f"  • Prior scan ({evidence.date}): {evidence.description[:100]}"
                )

        return "\n".join(lines)

    def _compute_description_similarity(self, desc1: str, desc2: str) -> float:
        """
        Compute simple keyword overlap similarity between two descriptions.
        Returns 0-1 score.
        
        Args:
            desc1: First description (CVE ID or short description)
            desc2: Second description
            
        Returns:
            Similarity score (0-1)
        """
        # Extract words
        words1 = set(desc1.lower().split())
        words2 = set(desc2.lower().split())
        
        # Compute Jaccard similarity
        if len(words1 | words2) == 0:
            return 0.0
        
        overlap = len(words1 & words2)
        total = len(words1 | words2)
        
        return overlap / total if total > 0 else 0.0

    def clear(self) -> None:
        """Clear all cached evidence (for testing)."""
        self.nvd_cache.clear()
        self.exploitdb_cache.clear()
        self.memory_findings.clear()
