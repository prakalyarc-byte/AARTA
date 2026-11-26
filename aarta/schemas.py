from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class ExploitStatus(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    SKIPPED = "skipped"           # gated out by confidence threshold
    NOT_ATTEMPTED = "not_attempted"


class ScanPhase(str, Enum):
    RECON = "recon"
    ANALYSIS = "analysis"
    GATING = "gating"
    EXPLOIT = "exploit"
    ANALYSIS_POST = "analysis_post"
    REPORT = "report"
    COMPLETE = "complete"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Recon Agent Output Models
# ---------------------------------------------------------------------------

class PortRecord(BaseModel):
    port: int
    protocol: str = "tcp"
    state: Optional[str] = None       # open / closed / filtered
    service: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None


class ServiceRecord(BaseModel):
    hostname: str = "unknown"
    ip_address: str = "0.0.0.0"
    os_guess: Optional[str] = None
    os_confidence: Optional[int] = None
    ports: List[PortRecord] = Field(default_factory=list)
    http_headers: Dict[str, str] = Field(default_factory=dict)
    raw_nmap_xml: Optional[str] = None
    raw_nikto_json: Optional[str] = None


class VulnIndicator(BaseModel):
    id: str                                   # e.g. "VULN-001" or "CVE-2021-44228"
    source: str                               # "nmap" | "nikto" | "nvd" | "manual"
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    description: Optional[str] = None
    affected_port: Optional[int] = None
    affected_service: Optional[str] = None
    affected_url: Optional[str] = None
    raw_evidence: Optional[str] = None
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)  # 0..1 exploit gating
    preliminary_severity: Severity = Severity.UNKNOWN
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)  # verified metadata only


# ---------------------------------------------------------------------------
# Exploit Agent Output Models
# ---------------------------------------------------------------------------

class ExploitResult(BaseModel):
    # Accept both naming conventions so existing call-sites keep working
    indicator_id: Optional[str] = None
    vuln_indicator_id: Optional[str] = None
    status: ExploitStatus = ExploitStatus.NOT_ATTEMPTED
    # legacy bool shim — set automatically from status
    success: bool = False
    technique: Optional[str] = None
    access_level: Optional[str] = None
    access: Optional[str] = None             # alias kept for mock_tools
    poc_reference: Optional[str] = None
    poc_ref: Optional[str] = None            # alias kept for mock_tools
    cvss_base_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    notes: Optional[str] = None
    skipped_reason: Optional[str] = None

    def model_post_init(self, __context: Any) -> None:
        # Normalise dual naming: prefer vuln_indicator_id, fall back to indicator_id
        if self.vuln_indicator_id is None and self.indicator_id is not None:
            self.vuln_indicator_id = self.indicator_id
        if self.indicator_id is None and self.vuln_indicator_id is not None:
            self.indicator_id = self.vuln_indicator_id
        # Sync success bool with status enum
        if self.status == ExploitStatus.SUCCESS:
            self.success = True


# ---------------------------------------------------------------------------
# Analysis Agent Output Models
# ---------------------------------------------------------------------------

class AttackChainStep(BaseModel):
    step_number: int
    vuln_indicator_id: str
    description: str
    technique: str
    precondition: Optional[str] = None
    outcome: str


class AttackChain(BaseModel):
    chain_id: str = "CHAIN-001"
    title: str = "Plausible Attack Chain"
    steps: List[Union[AttackChainStep, str]] = Field(default_factory=list)
    overall_impact: str = "unknown"
    likelihood: str = "unknown"           # "high" | "medium" | "low"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)  # kept from original for gating logic
    attack_vector: Optional[str] = None   # MITRE ATT&CK tactic/technique


class SeverityAssessment(BaseModel):
    vuln_indicator_id: str = "unknown"
    vuln_id: Optional[str] = None         # legacy alias
    cvss_v31_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_base: Optional[float] = Field(default=None, ge=0.0, le=10.0)  # legacy alias
    cvss_v31_vector: Optional[str] = None
    severity: Severity = Severity.UNKNOWN
    justification: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    requires_further_investigation: bool = False
    technique: Optional[str] = None
    impact_category: Optional[str] = None

    def model_post_init(self, __context: Any) -> None:
        # Keep both cvss aliases in sync
        if self.cvss_v31_score is None and self.cvss_base is not None:
            self.cvss_v31_score = self.cvss_base
        if self.cvss_base is None and self.cvss_v31_score is not None:
            self.cvss_base = self.cvss_v31_score
        # Sync legacy vuln_id alias
        if self.vuln_id is None and self.vuln_indicator_id != "unknown":
            self.vuln_id = self.vuln_indicator_id


class ExplanationBlock(BaseModel):
    # New rich fields from complete project
    vuln_indicator_id: Optional[str] = None
    technical_summary: Optional[str] = None
    executive_summary: Optional[str] = None
    owasp_category: Optional[str] = None
    cwe_reference: Optional[str] = None
    remediation_steps: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    # Original flat fields kept for backward compat (LLMAdapter returns these)
    title: Optional[str] = None
    body: Optional[str] = None


# ---------------------------------------------------------------------------
# Scan Metadata
# ---------------------------------------------------------------------------

class ScanMetadata(BaseModel):
    scan_id: str
    target: str
    start_time: datetime = Field(default_factory=datetime.utcnow)
    end_time: Optional[datetime] = None
    phase: ScanPhase = ScanPhase.RECON
    scan_variant: Optional[str] = None    # e.g. "AARTA-NoCoT"
    orchestrator_log: List[str] = Field(default_factory=list)
    extra_recon_triggered: bool = False
    notes: Optional[str] = None


# ---------------------------------------------------------------------------
# Top-Level Shared Context
# ---------------------------------------------------------------------------

class SharedContext(BaseModel):
    target: str = "127.0.0.1"
    scenario_id: Optional[str] = None
    variant_name: Optional[str] = None
    metadata: Optional[ScanMetadata] = None

    # Recon outputs
    ports: List[PortRecord] = Field(default_factory=list)
    services: List[ServiceRecord] = Field(default_factory=list)
    vuln_indicators: List[VulnIndicator] = Field(default_factory=list)

    # Exploit outputs
    exploit_results: List[ExploitResult] = Field(default_factory=list)

    # Analysis outputs
    attack_chains: List[AttackChain] = Field(default_factory=list)
    severity_assessments: List[SeverityAssessment] = Field(default_factory=list)
    explanations: List[ExplanationBlock] = Field(default_factory=list)
    gaps: List[str] = Field(default_factory=list)

    # Report outputs
    json_report_path: Optional[str] = None
    pdf_report_path: Optional[str] = None

    # Orchestrator state
    abort: bool = False
    abort_reason: Optional[str] = None
    scan_delta: Optional[Dict] = None
    execution_path: List[str] = Field(default_factory=list)

    class Config:
        use_enum_values = False   # keep enum instances so .value comparisons work
