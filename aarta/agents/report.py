import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

from ..schemas import SharedContext, ScanPhase
from ..logging_utils import setup_logging


class ReportAgent:
    def __init__(self):
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    class _NoCompressionCanvas(Canvas):
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("pageCompression", 0)
            super().__init__(*args, **kwargs)

    def _write_pdf(self, ctx: SharedContext, report: dict, out_pdf: str) -> None:
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(out_pdf, pagesize=letter, rightMargin=0.6 * inch, leftMargin=0.6 * inch, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
        story = []
        story.append(Paragraph(escape(f"AARTA Security Report - {ctx.scenario_id or 'ad-hoc'}"), styles["Title"]))
        story.append(Spacer(1, 0.15 * inch))

        summary_rows = [
            ["Target", escape(ctx.target)],
            ["Scenario", escape(ctx.scenario_id or "ad-hoc")],
            ["Variant", escape(ctx.variant_name or "default")],
            ["Findings", str(len(report["findings"]))],
            ["Attack Chains", str(len(report["attack_chains"]))],
            ["Severity Assessments", str(len(report["severity_assessments"]))],
        ]

        story.append(Paragraph("Executive Summary", styles["Heading2"]))
        summary_table = Table(summary_rows, colWidths=[1.9 * inch, 4.8 * inch])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                    ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#111827")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(summary_table)
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph(f"Target: {escape(ctx.target)}", styles["Normal"]))
        if ctx.variant_name:
            story.append(Paragraph(f"Variant: {escape(ctx.variant_name)}", styles["Normal"]))
        story.append(Spacer(1, 0.15 * inch))

        findings_rows = [["ID", "Source", "Confidence"]]
        for finding in report["findings"]:
            findings_rows.append([escape(finding["id"]), escape(finding["source"]), f"{finding['confidence']:.2f}"])
        story.append(Paragraph("Findings", styles["Heading2"]))
        findings_table = Table(findings_rows, hAlign="LEFT", colWidths=[1.6 * inch, 1.8 * inch, 1.2 * inch])
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ]
            )
        )
        story.append(findings_table)
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Finding Evidence and Remediation", styles["Heading2"]))
        for finding in report["findings"]:
            story.append(Paragraph(escape(f"{finding['id']} — {finding.get('description') or 'No description supplied.'}"), styles["BodyText"]))
            affected = finding.get("affected_service") or "Not identified"
            if finding.get("affected_port"):
                affected = f"{affected}:{finding['affected_port']}"
            story.append(Paragraph(escape(f"Affected service: {affected}"), styles["BodyText"]))
            evidence = finding.get("evidence") or "No raw scanner evidence was supplied."
            story.append(Paragraph(escape(f"Evidence: {evidence}"), styles["BodyText"]))
            story.append(Paragraph(escape(f"Remediation: {finding['remediation_guidance']}"), styles["BodyText"]))
            story.append(Spacer(1, 0.08 * inch))

        story.append(Paragraph("Attack Chains", styles["Heading2"]))
        for idx, chain in enumerate(report["attack_chains"], start=1):
            steps_formatted = []
            for step in chain.get("steps", []):
                if isinstance(step, dict):
                    desc = escape(str(step.get("description", "")))
                    tech = escape(str(step.get("technique", "")))
                    if tech:
                        steps_formatted.append(f"{desc} ({tech})")
                    else:
                        steps_formatted.append(desc)
                else:
                    steps_formatted.append(escape(str(step)))
            story.append(Paragraph(f"{idx}. {' -> '.join(steps_formatted)}", styles["BodyText"]))
        story.append(Spacer(1, 0.15 * inch))

        story.append(Paragraph("Severity", styles["Heading2"]))
        for severity in report["severity_assessments"]:
            cvss_display = severity.get('cvss_base') or severity.get('cvss_v31_score') or "N/A"
            story.append(Paragraph(escape(f"CVSS {cvss_display}: {severity['justification']}"), styles["BodyText"]))
        story.append(Spacer(1, 0.15 * inch))

        if report.get("gaps"):
            story.append(Paragraph("Gaps", styles["Heading2"]))
            for gap in report["gaps"]:
                story.append(Paragraph(" • " + escape(str(gap)), styles["BodyText"]))
        doc.build(story, canvasmaker=self._NoCompressionCanvas)

    def run(self, ctx: SharedContext, out_json: str = None, out_pdf: str = None) -> str:
        # Update metadata to completion
        if ctx.metadata:
            ctx.metadata.phase = ScanPhase.ERROR if ctx.abort else ScanPhase.COMPLETE
            ctx.metadata.end_time = datetime.utcnow()
        # Minimal OWASP-like JSON output
        if out_json is None:
            out_json = os.path.join(tempfile.gettempdir(), "aarta_report.json")
        if out_pdf is None:
            out_pdf = str(Path(out_json).with_suffix(".pdf"))
        report = {
            "target": ctx.target,
            "scenario_id": ctx.scenario_id,
            "variant_name": ctx.variant_name,
            "metadata": ctx.metadata.model_dump(mode="json") if ctx.metadata else None,
            "execution_summary": {
                "execution_path": ctx.execution_path,
                "duration_seconds": (
                    (ctx.metadata.end_time - ctx.metadata.start_time).total_seconds()
                    if ctx.metadata and ctx.metadata.end_time else None
                ),
                "mode": ctx.metadata.notes.removeprefix("mode=") if ctx.metadata and ctx.metadata.notes else "unknown",
                "error": ctx.abort_reason,
            },
            "services": [service.model_dump(mode="json") for service in ctx.services],
            "findings": [
                {
                    "id": v.id,
                    "source": v.source,
                    "description": v.description,
                    "confidence": v.confidence,
                    "severity": getattr(v.preliminary_severity, "value", v.preliminary_severity),
                    "cve_id": v.cve_id,
                    "cvss_score": v.cvss_score,
                    "affected_service": v.affected_service,
                    "affected_port": v.affected_port,
                    "affected_url": v.affected_url,
                    "evidence": v.raw_evidence,
                    "remediation_guidance": next(
                        (
                            step
                            for explanation in ctx.explanations
                            if explanation.vuln_indicator_id == v.id
                            for step in explanation.remediation_steps
                        ),
                        "No finding-specific remediation is configured. Review vendor guidance for the affected service, apply a supported fix or hardening change, and retest in the authorized lab.",
                    ),
                }
                for v in ctx.vuln_indicators
            ],
            "exploit_results": [r.model_dump(mode="json") for r in ctx.exploit_results],
            "attack_chains": [ac.model_dump(mode="json") for ac in ctx.attack_chains],
            "severity_assessments": [s.model_dump(mode="json") for s in ctx.severity_assessments],
            "explanations": [e.model_dump(mode="json") for e in ctx.explanations],
            "gaps": ctx.gaps,
            "simulated": bool(ctx.metadata and ctx.metadata.notes == "mode=mock"),
        }
        Path(out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(out_pdf).parent.mkdir(parents=True, exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        self._write_pdf(ctx, report, out_pdf)
        ctx.json_report_path = str(out_json)
        ctx.pdf_report_path = str(out_pdf)
        self.logger.info("Report written json=%s pdf=%s", out_json, out_pdf)
        return out_json
