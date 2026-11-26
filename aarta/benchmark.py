from __future__ import annotations

import csv
import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .orchestrator import Orchestrator
from .dashboard import generate_dashboard
from .logging_utils import setup_logging
from .scenarios.registry import list_scenarios


@dataclass(frozen=True)
class BenchmarkVariant:
    name: str
    use_cot: bool = True
    gate_exploits: bool = True
    single_agent: bool = False


@dataclass
class BenchmarkRow:
    variant: str
    scenario_id: str
    scenario_name: str
    detection_rate: float
    false_positive_rate: float
    time_to_report_seconds: float
    attack_chain_accuracy: float
    report_json: str
    report_pdf: str
    simulated: bool = True


VARIANTS: list[BenchmarkVariant] = [
    BenchmarkVariant(name="AARTA", use_cot=True, gate_exploits=True, single_agent=False),
    BenchmarkVariant(name="AARTA-NoCoT", use_cot=False, gate_exploits=True, single_agent=False),
    BenchmarkVariant(name="AARTA-NoGating", use_cot=True, gate_exploits=False, single_agent=False),
    BenchmarkVariant(name="AARTA-SingleAgent", use_cot=False, gate_exploits=True, single_agent=True),
]


def _normalize_steps(steps: Iterable[str]) -> list[str]:
    return [step.strip().lower() for step in steps]


def _chain_match(expected: list[str], observed: list[str]) -> float:
    return 1.0 if _normalize_steps(expected) == _normalize_steps(observed) else 0.0


def _compute_false_positive_rate(
    report: dict,
    threshold: float = 0.75,
    known_false_positive_ids: set[str] | None = None,
) -> float:
    if known_false_positive_ids is not None:
        known_negative_count = len(known_false_positive_ids)
        if not known_negative_count:
            return 0.0
        observed = {item.get("id") for item in report.get("findings", [])}
        return len(observed & known_false_positive_ids) / known_negative_count

    # Backward-compatible confidence-threshold proxy for older report formats.
    exploit_results = report.get("exploit_results", [])
    if not exploit_results:
        return 0.0
    low_confidence = 0
    for exploit_result in exploit_results:
        indicator_id = exploit_result.get("indicator_id")
        finding = next((item for item in report.get("findings", []) if item.get("id") == indicator_id), None)
        if finding and finding.get("confidence", 0.0) < threshold:
            low_confidence += 1
    return low_confidence / len(exploit_results)


class BenchmarkRunner:
    def __init__(self, output_dir: str | Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.logger = setup_logging(Path(__file__).resolve().parent / "aarta.log")

    def run(self) -> Path:
        self.logger.info("Benchmark run started output_dir=%s", self.output_dir)
        rows: list[BenchmarkRow] = []
        scenario_output_dir = self.output_dir / "reports"
        scenario_output_dir.mkdir(parents=True, exist_ok=True)

        for variant in VARIANTS:
            variant_dir = scenario_output_dir / variant.name
            variant_dir.mkdir(parents=True, exist_ok=True)
            orchestrator = Orchestrator(
                use_cot=variant.use_cot,
                gate_exploits=variant.gate_exploits,
                single_agent=variant.single_agent,
                variant_name=variant.name,
            )

            for scenario in list_scenarios():
                json_path = variant_dir / f"{scenario.scenario_id}.json"
                pdf_path = variant_dir / f"{scenario.scenario_id}.pdf"
                start = time.perf_counter()
                orchestrator.run_pipeline(
                    scenario.target,
                    mode="mock",
                    scenario_id=scenario.scenario_id,
                    out_json=str(json_path),
                    out_pdf=str(pdf_path),
                )
                elapsed = time.perf_counter() - start

                with json_path.open("r", encoding="utf-8") as handle:
                    report = json.load(handle)

                expected_finding_ids = set(scenario.expected_finding_ids)
                observed_finding_ids = {item.get("id") for item in report.get("findings", [])}
                detection_rate = (
                    len(expected_finding_ids & observed_finding_ids) / len(expected_finding_ids)
                    if expected_finding_ids else 0.0
                )
                expected_chains = scenario.expected_attack_chains
                observed_chains = [chain.get("steps", []) for chain in report.get("attack_chains", [])]
                if expected_chains:
                    chain_matches = sum(
                        1.0
                        for expected in expected_chains
                        if any(_chain_match(expected, observed) for observed in observed_chains)
                    )
                    attack_chain_accuracy = chain_matches / len(expected_chains)
                else:
                    attack_chain_accuracy = 0.0

                rows.append(
                    BenchmarkRow(
                        variant=variant.name,
                        scenario_id=scenario.scenario_id,
                        scenario_name=scenario.name,
                        detection_rate=detection_rate,
                        false_positive_rate=_compute_false_positive_rate(
                            report, known_false_positive_ids=set(scenario.known_false_positive_ids)
                        ),
                        time_to_report_seconds=elapsed,
                        attack_chain_accuracy=attack_chain_accuracy,
                        report_json=str(json_path),
                        report_pdf=str(pdf_path),
                        simulated=True,
                    )
                )

        summary_rows = self._summarize(rows)
        csv_path = self.output_dir / "benchmark_results.csv"
        self._write_csv(csv_path, [*rows, *summary_rows])
        dashboard_path = self.output_dir / "dashboard.html"
        generate_dashboard(csv_path, dashboard_path)
        self.logger.info("Benchmark artifacts written csv=%s dashboard=%s", csv_path, dashboard_path)
        return csv_path

    def _summarize(self, rows: list[BenchmarkRow]) -> list[BenchmarkRow]:
        summaries: list[BenchmarkRow] = []
        for variant in {row.variant for row in rows}:
            subset = [row for row in rows if row.variant == variant]
            summaries.append(
                BenchmarkRow(
                    variant=variant,
                    scenario_id="ALL",
                    scenario_name="Aggregate Summary",
                    detection_rate=sum(row.detection_rate for row in subset) / len(subset),
                    false_positive_rate=sum(row.false_positive_rate for row in subset) / len(subset),
                    time_to_report_seconds=sum(row.time_to_report_seconds for row in subset) / len(subset),
                    attack_chain_accuracy=sum(row.attack_chain_accuracy for row in subset) / len(subset),
                    report_json="",
                    report_pdf="",
                    simulated=True,
                )
            )
        return summaries

    def _write_csv(self, csv_path: Path, rows: list[BenchmarkRow]) -> None:
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=[
                    "variant",
                    "scenario_id",
                    "scenario_name",
                    "detection_rate",
                    "false_positive_rate",
                    "time_to_report_seconds",
                    "attack_chain_accuracy",
                    "report_json",
                    "report_pdf",
                    "simulated",
                ],
            )
            writer.writeheader()
            for row in rows:
                writer.writerow(
                    {
                        "variant": row.variant,
                        "scenario_id": row.scenario_id,
                        "scenario_name": row.scenario_name,
                        "detection_rate": f"{row.detection_rate:.3f}",
                        "false_positive_rate": f"{row.false_positive_rate:.3f}",
                        "time_to_report_seconds": f"{row.time_to_report_seconds:.3f}",
                        "attack_chain_accuracy": f"{row.attack_chain_accuracy:.3f}",
                        "report_json": row.report_json,
                        "report_pdf": row.report_pdf,
                        "simulated": row.simulated,
                    }
                )



def run_benchmark(output_dir: str | Path) -> Path:
    return BenchmarkRunner(output_dir).run()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="benchmark_output")
    args = parser.parse_args()
    csv_path = run_benchmark(args.output_dir)
    print(f"Benchmark results written to: {csv_path}")


if __name__ == "__main__":
    main()
