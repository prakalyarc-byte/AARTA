from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path


def _format_float(value: str) -> str:
    try:
        return f"{float(value):.3f}"
    except Exception:
        return value


def generate_dashboard(csv_path: str | Path, output_path: str | Path) -> Path:
    csv_path = Path(csv_path)
    output_path = Path(output_path)
    rows = list(csv.DictReader(csv_path.open("r", encoding="utf-8")))
    scenarios = [row for row in rows if row["scenario_id"] != "ALL"]
    summaries = [row for row in rows if row["scenario_id"] == "ALL"]

    by_variant = defaultdict(list)
    for row in scenarios:
        by_variant[row["variant"]].append(row)

    variants = sorted(by_variant.keys())
    scenario_ids = sorted({row["scenario_id"] for row in scenarios})

    def cell_for(variant: str, scenario_id: str) -> dict:
        for row in by_variant.get(variant, []):
            if row["scenario_id"] == scenario_id:
                return row
        return {}

    html = [
        "<!DOCTYPE html>",
        "<html lang=\"en\">",
        "<head>",
        "<meta charset=\"utf-8\" />",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />",
        "<title>AARTA Benchmark Dashboard</title>",
        "<style>",
        "body{font-family:Arial,Helvetica,sans-serif;margin:24px;background:#0f172a;color:#e2e8f0;}",
        "h1,h2{color:#f8fafc;}",
        ".card{background:#111827;border:1px solid #334155;border-radius:12px;padding:16px;margin-bottom:20px;box-shadow:0 8px 24px rgba(0,0,0,.18);}",
        "table{border-collapse:collapse;width:100%;margin-top:12px;background:#0b1220;}",
        "th,td{border:1px solid #334155;padding:10px;text-align:left;vertical-align:top;}",
        "th{background:#1e293b;color:#f8fafc;}",
        "tr:nth-child(even) td{background:#0f172a;}",
        ".metric{font-variant-numeric:tabular-nums;}",
        ".variant-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;}",
        ".variant-pill{background:#1d4ed8;color:#fff;border-radius:999px;padding:6px 10px;display:inline-block;font-size:12px;}",
        "a{color:#93c5fd;}",
        "</style>",
        "</head>",
        "<body>",
        "<h1>AARTA Benchmark Dashboard</h1>",
        "<div class=\"card\"><p>Simulated benchmark: all results are generated from bundled scenarios, not live targets. Detection rate is recall against labeled findings; false-positive rate is the share of labeled negative indicators reported; attack-chain accuracy is exact ordered step matching.</p></div>",
    ]

    html.append("<div class=\"card\"><h2>Variant Summary</h2><div class=\"variant-grid\">")
    for summary in sorted(summaries, key=lambda row: row["variant"]):
        html.append(
            f"<div class=\"card\"><span class=\"variant-pill\">{summary['variant']}</span>"
            f"<p>Detection Rate: <span class=\"metric\">{_format_float(summary['detection_rate'])}</span></p>"
            f"<p>False Positive Rate: <span class=\"metric\">{_format_float(summary['false_positive_rate'])}</span></p>"
            f"<p>Time-to-Report: <span class=\"metric\">{_format_float(summary['time_to_report_seconds'])}s</span></p>"
            f"<p>Attack Chain Accuracy: <span class=\"metric\">{_format_float(summary['attack_chain_accuracy'])}</span></p></div>"
        )
    html.append("</div></div>")

    html.append("<div class=\"card\"><h2>Scenario Comparison</h2>")
    html.append("<table><thead><tr><th>Scenario</th>")
    for variant in variants:
        html.append(f"<th>{variant}</th>")
    html.append("</tr><tr><th>Metric</th>")
    for _ in variants:
        html.append("<th>DR / FPR / TTR</th>")
    html.append("</tr></thead><tbody>")

    for scenario_id in scenario_ids:
        row = next(r for r in scenarios if r["scenario_id"] == scenario_id)
        html.append(f"<tr><td><strong>{row['scenario_name']}</strong><br />{scenario_id}</td>")
        for variant in variants:
            cell = cell_for(variant, scenario_id)
            html.append(
                "<td>"
                f"DR: <span class=\"metric\">{cell.get('detection_rate', '-')}</span><br />"
                f"FPR: <span class=\"metric\">{cell.get('false_positive_rate', '-')}</span><br />"
                f"TTR: <span class=\"metric\">{cell.get('time_to_report_seconds', '-') }s</span><br />"
                f"<a href=\"{cell.get('report_json', '#')}\">JSON</a> | "
                f"<a href=\"{cell.get('report_pdf', '#')}\">PDF</a>"
                "</td>"
            )
        html.append("</tr>")
    html.append("</tbody></table></div>")

    html.append("</body></html>")
    output_path.write_text("\n".join(html), encoding="utf-8")
    return output_path
