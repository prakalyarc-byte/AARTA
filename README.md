# AARTA

**Agentic AI Automated Red Team Attacks** is an educational cybersecurity research prototype for studying agent orchestration, evidence-grounded vulnerability analysis, validation gating, and simulated benchmark comparisons. Mock scenarios are the default and run offline.

> Use only against systems you own or have explicit written authorization to assess. Bundled scenarios are simulated; benchmark results are not evidence of real-world detection performance.

## Project goals

AARTA explores how reconnaissance, analysis, gated validation, and reporting agents can share structured evidence. It preserves four research variants and includes a local Streamlit interface, SQLite scan history, optional LLM/NVD enrichment, and JSON/PDF reports.

## Features

- Mock-first pipeline with three bundled scenarios
- Scope validation against a CIDR allowlist before every assessment
- Reconnaissance, vulnerability analysis, confidence gating, post-validation analysis, and reporting stages
- RAG context for verified CVE data and historical findings
- Optional Anthropic and NVD integrations; unavailable services degrade without inventing metadata
- SQLite history and finding deltas
- JSON and PDF reports
- Reproducible simulated benchmark across AARTA, AARTA-NoCoT, AARTA-NoGating, and AARTA-SingleAgent
- Streamlit dashboard for assessment, findings, execution stages, attack chains, validation output, and report download

## Architecture

```mermaid
flowchart LR
    UI[Streamlit dashboard or CLI] --> Scope[Scope allowlist]
    Scope --> Recon[Recon agent]
    Recon --> Memory[(SQLite history)]
    Recon --> Analysis[Vulnerability analysis]
    Memory --> RAG[RAG context]
    NVD[Optional NVD metadata] --> RAG
    Analysis --> Gate[Confidence gate]
    Gate --> Validation[Safe validation agent]
    Validation --> Post[Post-validation analysis]
    Post --> Report[JSON and PDF reports]
```

RAG contains only retrieved or explicitly supplied evidence. Scanner output, historical records, and retrieved text are treated as untrusted data in LLM prompts. Mock mode does not manufacture CVE records or CVSS scores.

## Windows setup

From PowerShell in the repository directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r aarta\requirements.txt
```

### Run a mock scenario

```powershell
python -m aarta.run_demo --target 127.0.0.1 --scenario sqli_web_app
```

Reports default to the system temporary directory. To set explicit paths, use the Python API:

```powershell
python -c "from aarta.orchestrator import Orchestrator; c=Orchestrator().run_pipeline('127.0.0.1', scenario_id='sqli_web_app', out_json='reports/demo.json', out_pdf='reports/demo.pdf'); print(c.json_report_path, c.pdf_report_path)"
```

### Launch the dashboard

```powershell
python -m streamlit run aarta/ui/dashboard_final.py
```

Select **Sample Scenario** for offline simulation. A **Lab IP** assessment still requires the target to be included in the configured allowlist.

### Run tests and benchmark

```powershell
python -m pytest tests -q
python -m aarta.benchmark --output-dir benchmark_output
```

Benchmark CSV, HTML, and per-scenario reports are generated under `benchmark_output/` and are ignored by Git.

## Optional integrations

Copy `.env.example` to `.env` and load it in your shell or process manager. Real tools and live LLM calls remain disabled by default. To permit a real lab run, set `AARTA_ALLOW_REAL_TOOLS=1` and `AARTA_ALLOWED_SUBNETS` to the exact authorized lab CIDR(s). The application rejects targets outside this list. Install Nmap, Nikto, and SQLMap separately and ensure they are available on `PATH`.

For optional Anthropic analysis, install the `anthropic` dependency and set both `AARTA_ALLOW_REAL_LLM=1` and `ANTHROPIC_API_KEY`. For current CVE enrichment, set `NVD_API_KEY` if you have one; public NVD access may be rate limited. Missing integrations do not create substitute CVEs or metrics.

## Benchmark definitions

The bundled benchmark is **simulated**. Detection rate is recall over scenario-labeled findings. False-positive rate is observed known-negative indicators divided by the scenario's known-negative indicators. Attack-chain accuracy is exact ordered-step matching. Time-to-report is measured wall-clock time and varies by machine. See [TESTING.md](TESTING.md) for interpretation limits.

## Screenshots

These genuine dashboard captures use the bundled simulated SQL injection scenario against `127.0.0.1`. Real tools and external services were disabled during capture; the findings and benchmark values shown are fixture data, not live scan results. All seven full-size screenshots are included in [`screenshots/`](screenshots/).

<details>
<summary>Open the dashboard screenshot gallery</summary>

### Overview

![AARTA dashboard overview and safe default configuration](screenshots/01-overview.png)

### Run configuration

![Sample scenario configuration targeting loopback](screenshots/02-run-configuration.png)

### Findings

![Simulated findings, severity assessment, and evidence gaps](screenshots/03-findings.png)

### Attack chain

![Scenario-defined attack chain with confidence and ordered steps](screenshots/04-attack-chains.png)

### Validation results

![Validation outcomes gated by confidence and safe execution settings](screenshots/05-validation-results.png)

### Analytics

![Assessment analytics and simulated benchmark comparison](screenshots/06-analytics.png)

### Reports

![JSON and PDF report downloads with a JSON preview](screenshots/07-report-downloads.png)

</details>

## Limitations

- Bundled mock scenarios are small and hand-authored; they are not representative of arbitrary networks.
- The built-in analysis mock returns scenario-defined assessments for reproducibility.
- Real tool execution remains optional and requires separately installed binaries, explicit environment enablement, and a narrow authorized CIDR allowlist.
- The current validator is not a substitute for organizational authorization, lab isolation, or operational review.
- Dashboard history is session-local; persistent scan history is available through SQLite memory but does not yet provide a full archival browser.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SETUP.md](SETUP.md), [TESTING.md](TESTING.md), and [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).
