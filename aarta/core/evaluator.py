"""
AARTA Evaluation Framework
Implements the experimental design from Section 5 of the methodology.

Metrics:
  - DR  (Detection Rate):       True Positives / Total Ground-Truth Vulnerabilities
  - FPR (False Positive Rate):  False Positives / Total Reported Findings
  - TTR (Time-to-Report):       Wall-clock time from target input to final PDF
  - RQS (Report Quality Score): Placeholder for blind human expert rating (1-5)
  - ACA (Attack Chain Accuracy): % of multi-vuln chains correctly identified

Supports:
  - Ablation study variants (AARTA-NoCoT, AARTA-NoGating, AARTA-SingleAgent)
  - Benchmark dataset loading from VulnHub/HackTheBox ground-truth manifests
"""
import json
import time
import logging
import copy
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

from aarta.schemas import SharedContext
from aarta.config import AARTAConfig, DEFAULT_CONFIG, get_variant_config

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Ground Truth Models
# ---------------------------------------------------------------------------

@dataclass
class GroundTruthVuln:
    vuln_id: str
    cve_id: Optional[str]
    description: str
    severity: str
    affected_port: Optional[int] = None
    attack_chain_member: bool = False


@dataclass
class BenchmarkTarget:
    name: str            # e.g., "DVWA", "Metasploitable2"
    target_ip: str
    ground_truth: list = field(default_factory=list)
    source: str = "VulnHub"  # "VulnHub" | "HackTheBox"


# ---------------------------------------------------------------------------
# Evaluation Metrics
# ---------------------------------------------------------------------------

@dataclass
class EvaluationResult:
    variant: str
    target_name: str
    target_ip: str
    scan_id: str
    start_time: str
    end_time: str
    ttr_seconds: float

    total_ground_truth: int
    true_positives: int
    false_positives: int
    false_negatives: int
    detection_rate: float      # TP / total_ground_truth
    false_positive_rate: float # FP / total_reported

    attack_chain_accuracy: float  # % chains correctly identified
    report_quality_score: Optional[float] = None  # Human-rated 1-5; filled post-hoc

    total_reported_findings: int = 0
    chains_identified: int = 0
    chains_in_ground_truth: int = 0

    def to_dict(self) -> dict:
        return {
            "variant": self.variant,
            "target": self.target_name,
            "scan_id": self.scan_id,
            "ttr_seconds": round(self.ttr_seconds, 2),
            "detection_rate": round(self.detection_rate, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "attack_chain_accuracy": round(self.attack_chain_accuracy, 4),
            "report_quality_score": self.report_quality_score,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "total_reported": self.total_reported_findings,
            "chains_identified": self.chains_identified,
            "chains_ground_truth": self.chains_in_ground_truth,
        }


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

class AARTAEvaluator:
    """
    Runs AARTA against benchmark targets and computes evaluation metrics.
    Supports all ablation study variants.
    """

    def __init__(self, output_dir: str = "reports/eval"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def evaluate(
        self,
        target: BenchmarkTarget,
        variant: str = "AARTA",
        config: AARTAConfig = None,
    ) -> EvaluationResult:
        """
        Run AARTA against a benchmark target and compute metrics.

        Parameters
        ----------
        target : BenchmarkTarget
            The benchmark machine with ground-truth manifest.
        variant : str
            Ablation variant name.
        config : AARTAConfig
            Base configuration (will be modified for variant).

        Returns
        -------
        EvaluationResult
            All computed metrics.
        """
        var_config = get_variant_config(variant, config)

        logger.info(f"[Eval] Running variant={variant} against {target.name} ({target.target_ip})")

        t0 = time.time()
        start_dt = datetime.utcnow().isoformat()

        try:
            # Note: orchestrator.run() is available in the main project
            from aarta.orchestrator import Orchestrator
            orchestrator = Orchestrator(config=var_config)
            context = orchestrator.run_pipeline(target.target_ip)
        except Exception as e:
            logger.error(f"[Eval] Orchestrator failed: {e}")
            return self._error_result(variant, target, start_dt, time.time() - t0)

        ttr = time.time() - t0
        end_dt = datetime.utcnow().isoformat()

        return self._compute_metrics(context, target, variant, start_dt, end_dt, ttr)

    def run_benchmark_suite(
        self,
        targets: list,
        variants: list = None,
        config: AARTAConfig = None,
    ) -> list:
        """
        Run all variants against all targets.
        Produces the full experimental results table from Section 5.
        """
        variants = variants or ["AARTA", "AARTA-NoCoT", "AARTA-NoGating", "AARTA-SingleAgent"]
        results = []

        for target in targets:
            for variant in variants:
                logger.info(f"[Eval] === {variant} | {target.name} ===")
                result = self.evaluate(target, variant, config)
                results.append(result)
                self._save_result(result)

        self._write_summary_csv(results)
        return results

    # -----------------------------------------------------------------------
    # Metric Computation
    # -----------------------------------------------------------------------

    def _compute_metrics(
        self,
        context: SharedContext,
        target: BenchmarkTarget,
        variant: str,
        start_dt: str,
        end_dt: str,
        ttr: float,
    ) -> EvaluationResult:
        """Compute DR, FPR, ACA metrics by comparing findings to ground truth."""

        reported_ids = {vi.id for vi in context.vuln_indicators}
        gt_vulns = target.ground_truth

        # Match reported findings to ground truth by CVE or description substring
        true_positives = 0
        false_negatives = 0
        matched_gts = set()

        for gt in gt_vulns:
            matched = False
            for vi in context.vuln_indicators:
                # CVE match
                if gt.cve_id and vi.cve_id and gt.cve_id.upper() == vi.cve_id.upper():
                    matched = True
                    break
                # Port + keyword match
                if gt.affected_port and vi.affected_port == gt.affected_port:
                    gt_kws = set(gt.description.lower().split())
                    vi_kws = set(vi.description.lower().split())
                    if len(gt_kws & vi_kws) >= 2:
                        matched = True
                        break

            if matched:
                true_positives += 1
                matched_gts.add(gt.vuln_id)
            else:
                false_negatives += 1

        false_positives = len(context.vuln_indicators) - true_positives
        total_reported = len(context.vuln_indicators)

        dr = true_positives / len(gt_vulns) if gt_vulns else 0.0
        fpr = false_positives / total_reported if total_reported > 0 else 0.0

        # Attack chain accuracy
        gt_chains = sum(1 for gt in gt_vulns if gt.attack_chain_member)
        # Approximate: count chains where >= 2 steps correspond to GT vulns
        correct_chains = 0
        for chain in context.attack_chains:
            matched_steps = sum(
                1 for step in chain.steps
                if any(
                    step.vuln_indicator_id == vi.id
                    for vi in context.vuln_indicators
                    if vi.cve_id in {gt.cve_id for gt in gt_vulns if gt.attack_chain_member}
                )
            )
            if matched_steps >= 2:
                correct_chains += 1

        aca = correct_chains / max(gt_chains, 1)

        # Get scan_id from metadata if available
        scan_id = context.metadata.scan_id if context.metadata else "unknown"

        return EvaluationResult(
            variant=variant,
            target_name=target.name,
            target_ip=target.target_ip,
            scan_id=scan_id,
            start_time=start_dt,
            end_time=end_dt,
            ttr_seconds=ttr,
            total_ground_truth=len(gt_vulns),
            true_positives=true_positives,
            false_positives=false_positives,
            false_negatives=false_negatives,
            detection_rate=dr,
            false_positive_rate=fpr,
            attack_chain_accuracy=aca,
            total_reported_findings=total_reported,
            chains_identified=len(context.attack_chains),
            chains_in_ground_truth=gt_chains,
        )

    def _error_result(
        self, variant: str, target: BenchmarkTarget, start_dt: str, ttr: float
    ) -> EvaluationResult:
        return EvaluationResult(
            variant=variant, target_name=target.name, target_ip=target.target_ip,
            scan_id="ERROR", start_time=start_dt, end_time=datetime.utcnow().isoformat(),
            ttr_seconds=ttr, total_ground_truth=len(target.ground_truth),
            true_positives=0, false_positives=0, false_negatives=len(target.ground_truth),
            detection_rate=0.0, false_positive_rate=0.0, attack_chain_accuracy=0.0,
        )

    # -----------------------------------------------------------------------
    # Output
    # -----------------------------------------------------------------------

    def _save_result(self, result: EvaluationResult) -> None:
        path = self.output_dir / f"eval_{result.variant}_{result.target_name}_{result.scan_id}.json"
        with open(path, "w") as f:
            json.dump(result.to_dict(), f, indent=2)

    def _write_summary_csv(self, results: list) -> None:
        csv_path = self.output_dir / "benchmark_summary.csv"
        headers = [
            "variant", "target", "ttr_seconds", "detection_rate",
            "false_positive_rate", "attack_chain_accuracy",
            "true_positives", "false_positives", "false_negatives",
            "total_reported", "chains_identified", "chains_ground_truth",
        ]
        rows = [",".join(headers)]
        for r in results:
            d = r.to_dict()
            rows.append(",".join(str(d.get(h, "")) for h in headers))
        csv_path.write_text("\n".join(rows), encoding="utf-8")
        logger.info(f"[Eval] Benchmark summary written: {csv_path}")


# ---------------------------------------------------------------------------
# Sample Benchmark Dataset (DVWA + Metasploitable2)
# ---------------------------------------------------------------------------

SAMPLE_BENCHMARK_TARGETS = [
    BenchmarkTarget(
        name="DVWA",
        target_ip="192.168.56.101",
        source="VulnHub",
        ground_truth=[
            GroundTruthVuln("GT-001", "CVE-2017-5487", "WordPress REST API User Enumeration", "medium", 80),
            GroundTruthVuln("GT-002", None, "SQL Injection in login form", "critical", 80, attack_chain_member=True),
            GroundTruthVuln("GT-003", None, "Reflected XSS in search parameter", "high", 80, attack_chain_member=True),
            GroundTruthVuln("GT-004", None, "File Upload allowing PHP execution", "critical", 80, attack_chain_member=True),
            GroundTruthVuln("GT-005", None, "Local File Inclusion", "high", 80),
            GroundTruthVuln("GT-006", None, "Command Injection", "critical", 80),
            GroundTruthVuln("GT-007", None, "CSRF in password change", "medium", 80),
            GroundTruthVuln("GT-008", None, "Insecure CAPTCHA bypass", "low", 80),
        ],
    ),
    BenchmarkTarget(
        name="Metasploitable2",
        target_ip="192.168.56.102",
        source="VulnHub",
        ground_truth=[
            GroundTruthVuln("GT-101", "CVE-2011-2523", "vsftpd 2.3.4 backdoor", "critical", 21, attack_chain_member=True),
            GroundTruthVuln("GT-102", "CVE-2004-2687", "distcc Remote Code Execution", "critical", 3632, attack_chain_member=True),
            GroundTruthVuln("GT-103", None, "Anonymous FTP access enabled", "medium", 21),
            GroundTruthVuln("GT-104", "CVE-2008-4250", "MS08-067 NetAPI vulnerability", "critical", 445, attack_chain_member=True),
            GroundTruthVuln("GT-105", None, "Samba 3.x misconfiguration", "high", 139),
            GroundTruthVuln("GT-106", None, "Telnet service exposed", "high", 23),
            GroundTruthVuln("GT-107", None, "PostgreSQL with default credentials", "high", 5432),
            GroundTruthVuln("GT-108", None, "Tomcat manager with default credentials", "critical", 8180, attack_chain_member=True),
        ],
    ),
]
