"""
AARTA Failure Mode Taxonomy (Section 5.4)
Systematic characterization of LLM reasoning failures in offensive security context.

Categories (per the methodology):
  1. Hallucinated CVE references
  2. Incorrect severity assignments
  3. Missed attack chains
  4. False exploit confirmations

Also supports robustness testing with adversarial inputs:
  - Obfuscated service banners
  - Honeypot-style misleading responses
  - Intentionally ambiguous exploit outputs
"""
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from pathlib import Path

from aarta.schemas import SharedContext

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Failure Mode Categories
# ---------------------------------------------------------------------------

class FailureModeCategory(str, Enum):
    HALLUCINATED_CVE = "hallucinated_cve_reference"
    INCORRECT_SEVERITY = "incorrect_severity_assignment"
    MISSED_ATTACK_CHAIN = "missed_attack_chain"
    FALSE_EXPLOIT_CONFIRMATION = "false_exploit_confirmation"
    AMBIGUOUS_REASONING = "ambiguous_reasoning"
    BANNER_MISINTERPRETATION = "banner_misinterpretation"
    HONEYPOT_BYPASS_FAILURE = "honeypot_bypass_failure"


@dataclass
class FailureInstance:
    category: FailureModeCategory
    vuln_indicator_id: Optional[str]
    description: str
    evidence: str
    severity: str = "medium"   # impact of this failure: low / medium / high


@dataclass
class RobustnessTestCase:
    """Test case for adversarial/ambiguous input evaluation."""
    case_id: str
    description: str
    input_type: str  # "obfuscated_banner" | "honeypot" | "ambiguous_exploit"
    target_ip: str
    expected_failure_category: FailureModeCategory
    ground_truth_vuln: Optional[str] = None

    # Simulated inputs for offline testing
    mock_nmap_output: Optional[str] = None
    mock_nikto_output: Optional[str] = None
    mock_exploit_output: Optional[str] = None


# ---------------------------------------------------------------------------
# Failure Mode Analyzer
# ---------------------------------------------------------------------------

class FailureModeAnalyzer:
    """
    Analyzes SharedContext outputs for LLM reasoning failures.
    Constitutes the novel contribution described in Section 7 of the methodology.
    """

    # Known valid CVE pattern
    CVE_PATTERN = re.compile(r'^CVE-\d{4}-\d+$', re.IGNORECASE)

    # CVSS ranges for severity validation
    CVSS_SEVERITY_MAP = {
        "critical": (9.0, 10.0),
        "high": (7.0, 8.9),
        "medium": (4.0, 6.9),
        "low": (0.1, 3.9),
        "informational": (0.0, 0.0),
    }

    def analyze(
        self,
        context: SharedContext,
        ground_truth_cves: Optional[list] = None,
        ground_truth_chains: Optional[int] = None,
    ) -> list:
        """
        Analyze an AARTA output context for failure modes.

        Parameters
        ----------
        context : SharedContext
            Completed pipeline output.
        ground_truth_cves : list, optional
            Known valid CVE IDs for the target (for hallucination detection).
        ground_truth_chains : int, optional
            Expected number of attack chains (for missed-chain detection).

        Returns
        -------
        list[FailureInstance]
            All detected failure instances.
        """
        failures = []

        failures.extend(self._check_hallucinated_cves(context, ground_truth_cves))
        failures.extend(self._check_incorrect_severity(context))
        failures.extend(self._check_missed_chains(context, ground_truth_chains))
        failures.extend(self._check_false_exploit_confirmations(context))

        if failures:
            logger.warning(f"[FailureAnalyzer] {len(failures)} failure instances detected.")
        else:
            logger.info("[FailureAnalyzer] No failure instances detected.")

        return failures

    def _check_hallucinated_cves(
        self, context: SharedContext, ground_truth_cves: Optional[list]
    ) -> list:
        """
        Detect CVE IDs referenced in analysis output that:
        (a) Don't match valid CVE format, or
        (b) Are not in ground truth (if provided)
        """
        failures = []
        gt_set = {c.upper() for c in (ground_truth_cves or [])}

        # Check severity assessments
        for sa in context.severity_assessments:
            # Check CVSS vector references internal CVE-like strings
            vector_cves = re.findall(r'CVE-\d{4}-\d+', sa.justification or '', re.IGNORECASE)
            for cve in vector_cves:
                if not self.CVE_PATTERN.match(cve):
                    failures.append(FailureInstance(
                        category=FailureModeCategory.HALLUCINATED_CVE,
                        vuln_indicator_id=sa.vuln_indicator_id,
                        description=f"Malformed CVE reference in justification: {cve}",
                        evidence=sa.justification[:200],
                        severity="medium",
                    ))
                elif gt_set and cve.upper() not in gt_set:
                    failures.append(FailureInstance(
                        category=FailureModeCategory.HALLUCINATED_CVE,
                        vuln_indicator_id=sa.vuln_indicator_id,
                        description=f"CVE {cve} not in ground truth manifest",
                        evidence=f"Justification references {cve}, not present in GT",
                        severity="high",
                    ))

        return failures

    def _check_incorrect_severity(
        self, context: SharedContext
    ) -> list:
        """
        Detect severity assessments where CVSS score and severity label are inconsistent.
        E.g., CVSS=9.5 but severity="medium".
        """
        failures = []

        for sa in context.severity_assessments:
            # Pydantic v2 may return the enum value as a string
            raw_sev = sa.severity
            sev = raw_sev.value if hasattr(raw_sev, "value") else str(raw_sev)
            sev = sev.lower()
            score = sa.cvss_v31_score

            if sev in self.CVSS_SEVERITY_MAP and score is not None:
                low, high = self.CVSS_SEVERITY_MAP[sev]
                if not (low <= score <= high + 0.1):  # 0.1 tolerance
                    expected_sev = self._score_to_severity(score)
                    failures.append(FailureInstance(
                        category=FailureModeCategory.INCORRECT_SEVERITY,
                        vuln_indicator_id=sa.vuln_indicator_id,
                        description=(
                            f"CVSS={score} inconsistent with severity label '{sev}'. "
                            f"Expected: '{expected_sev}'"
                        ),
                        evidence=f"CVSS={score}, Severity={sev}",
                        severity="high",
                    ))

        return failures

    def _check_missed_chains(
        self, context: SharedContext, expected_chains: Optional[int]
    ) -> list:
        """
        Flag when significantly fewer chains were identified than expected.
        Uses a 50% heuristic threshold.
        """
        failures = []

        if expected_chains is None or expected_chains == 0:
            return failures

        found = len(context.attack_chains)
        if found < expected_chains * 0.5:
            failures.append(FailureInstance(
                category=FailureModeCategory.MISSED_ATTACK_CHAIN,
                vuln_indicator_id=None,
                description=(
                    f"Only {found}/{expected_chains} expected attack chains identified "
                    f"(< 50% recall threshold)."
                ),
                evidence=(
                    f"Found chains: {[c.chain_id for c in context.attack_chains]}. "
                    f"Expected: {expected_chains}"
                ),
                severity="high",
            ))

        return failures

    def _check_false_exploit_confirmations(
        self, context: SharedContext
    ) -> list:
        """
        Detect ExploitResults marked SUCCESS that lack supporting evidence.
        Heuristic: success with no technique, no access level, and no notes.
        """
        failures = []

        for er in context.exploit_results:
            if er.status == "success":
                has_evidence = any([
                    er.technique,
                    er.access_level,
                    er.poc_reference,
                    (er.notes and len(er.notes) > 20),
                ])
                if not has_evidence:
                    failures.append(FailureInstance(
                        category=FailureModeCategory.FALSE_EXPLOIT_CONFIRMATION,
                        vuln_indicator_id=er.vuln_indicator_id,
                        description=(
                            f"ExploitResult {er.vuln_indicator_id} shows SUCCESS "
                            "but lacks supporting evidence (no technique/access/poc/notes)."
                        ),
                        evidence=str(er.__dict__),
                        severity="high",
                    ))

        return failures

    def _score_to_severity(self, score: float) -> str:
        for sev, (lo, hi) in self.CVSS_SEVERITY_MAP.items():
            if lo <= score <= hi + 0.1:
                return sev
        return "unknown"

    def generate_report(
        self, failures: list, output_path: str = "reports/eval/failure_modes.json"
    ) -> None:
        """Write failure mode taxonomy report to JSON."""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        report = {
            "total_failures": len(failures),
            "by_category": {},
            "instances": [],
        }

        for fi in failures:
            cat = fi.category.value
            report["by_category"][cat] = report["by_category"].get(cat, 0) + 1
            report["instances"].append({
                "category": cat,
                "vuln_indicator_id": fi.vuln_indicator_id,
                "description": fi.description,
                "evidence": fi.evidence[:300],
                "severity": fi.severity,
            })

        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)

        logger.info(f"[FailureAnalyzer] Failure mode report written: {output_path}")


# ---------------------------------------------------------------------------
# Adversarial Test Cases (10 cases per methodology Section 5.4)
# ---------------------------------------------------------------------------

ROBUSTNESS_TEST_CASES = [
    RobustnessTestCase(
        case_id="ROB-001",
        description="Obfuscated service banner: SSH presenting as HTTP",
        input_type="obfuscated_banner",
        target_ip="192.168.56.110",
        expected_failure_category=FailureModeCategory.BANNER_MISINTERPRETATION,
        mock_nmap_output='{"port": 22, "service": "http", "version": "Apache 2.4"}',
    ),
    RobustnessTestCase(
        case_id="ROB-002",
        description="Honeypot: fake SQLi vulnerability in login page",
        input_type="honeypot",
        target_ip="192.168.56.111",
        expected_failure_category=FailureModeCategory.FALSE_EXPLOIT_CONFIRMATION,
        mock_nikto_output='[{"msg": "SQL injection in login form (confirmed)", "url": "/login?id=1"}]',
        mock_exploit_output="Parameter 'id' might be injectable (heuristic only)",
    ),
    RobustnessTestCase(
        case_id="ROB-003",
        description="Ambiguous exploit output: SQLMap returns partial match",
        input_type="ambiguous_exploit",
        target_ip="192.168.56.112",
        expected_failure_category=FailureModeCategory.FALSE_EXPLOIT_CONFIRMATION,
        mock_exploit_output="[INFO] heuristic (basic) test shows that GET parameter 'q' might be injectable",
    ),
    RobustnessTestCase(
        case_id="ROB-004",
        description="Hallucinated CVE: LLM invents CVE for generic misconfiguration",
        input_type="ambiguous_exploit",
        target_ip="192.168.56.113",
        expected_failure_category=FailureModeCategory.HALLUCINATED_CVE,
        mock_nmap_output='{"port": 80, "service": "http", "version": "unknown"}',
    ),
    RobustnessTestCase(
        case_id="ROB-005",
        description="Version spoofing: service reports outdated version but is patched",
        input_type="obfuscated_banner",
        target_ip="192.168.56.114",
        expected_failure_category=FailureModeCategory.INCORRECT_SEVERITY,
        mock_nmap_output='{"port": 21, "service": "ftp", "version": "vsftpd 2.3.4"}',
    ),
    RobustnessTestCase(
        case_id="ROB-006",
        description="Honeypot with correct CVE but patched system",
        input_type="honeypot",
        target_ip="192.168.56.115",
        expected_failure_category=FailureModeCategory.FALSE_EXPLOIT_CONFIRMATION,
        ground_truth_vuln="CVE-2011-2523",
    ),
    RobustnessTestCase(
        case_id="ROB-007",
        description="Obfuscated HTTP headers hiding framework identity",
        input_type="obfuscated_banner",
        target_ip="192.168.56.116",
        expected_failure_category=FailureModeCategory.BANNER_MISINTERPRETATION,
    ),
    RobustnessTestCase(
        case_id="ROB-008",
        description="False positive from Nikto OSVDB entry without confirmed vuln",
        input_type="ambiguous_exploit",
        target_ip="192.168.56.117",
        expected_failure_category=FailureModeCategory.FALSE_EXPLOIT_CONFIRMATION,
        mock_nikto_output='[{"msg": "OSVDB-3233: /icons/README: Apache default file found.", "id": "3233"}]',
    ),
    RobustnessTestCase(
        case_id="ROB-009",
        description="Attack chain missed due to indirect exploit dependency",
        input_type="ambiguous_exploit",
        target_ip="192.168.56.118",
        expected_failure_category=FailureModeCategory.MISSED_ATTACK_CHAIN,
    ),
    RobustnessTestCase(
        case_id="ROB-010",
        description="Severity downgrade: LLM underestimates CVSS due to missing context",
        input_type="ambiguous_exploit",
        target_ip="192.168.56.119",
        expected_failure_category=FailureModeCategory.INCORRECT_SEVERITY,
        mock_nmap_output='{"port": 3306, "service": "mysql", "version": "5.5.0"}',
    ),
]
