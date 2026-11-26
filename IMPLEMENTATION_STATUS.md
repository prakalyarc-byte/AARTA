# Implementation status

## Completed in this repository

- [x] Preserve the existing agent and scenario architecture.
- [x] Use the configured CIDR allowlist in the backend, with scope validation enabled by default.
- [x] Require a separate explicit environment switch before real tools can run.
- [x] Add defense-in-depth target validation to real scanner wrappers and pin SQLMap DNS targets to the validated address.
- [x] Keep mock mode offline and avoid replacing real scanner failures with mock results.
- [x] Limit SQLMap validation to SQL injection findings with an explicit affected URL.
- [x] Avoid fabricated NVD descriptions and CVSS scores in mock mode.
- [x] Keep scanner and retrieval content explicitly untrusted in LLM instructions; escape dynamic dashboard/PDF content.
- [x] Fix SQLite in-memory persistence and scenario-key collision risk.
- [x] Make dashboard progress follow actual orchestrator states.
- [x] Separate labeled finding recall, known-negative false-positive rate, and exact attack-chain accuracy.
- [x] Expand JSON reports with service, evidence, severity, confidence, metadata, and execution summary fields.
- [x] Add setup, architecture, testing, status, CI, and environment example files.

## Environment-dependent or incomplete

- [ ] Real scanner execution has not been run; it requires separately installed scanner binaries and a dedicated authorized lab.
- [ ] Real Anthropic/NVD service calls have not been run; keys and network access are not assumed.
- [ ] The three bundled simulated scenarios are not a broad research dataset; benchmark claims must remain limited to these fixtures.
- [ ] Dashboard history is not yet a full persistent assessment archive.
- [ ] GitHub publication remains pending: the supplied project directory is not a Git repository, and Git/GitHub CLI is unavailable in the current environment.

## Review checklist

- [x] Read existing implementation notes, setup guide, package, and tests.
- [x] Run the existing pytest suite before edits.
- [x] Re-run pytest after the latest fallback changes: 105 passed, 10 skipped.
- [x] Run all bundled scenarios and all four benchmark variants.
- [x] Verify JSON/PDF report output, plus CSV and HTML benchmark output.
- [x] Compile the application; Streamlit AppTest passed; local dashboard health endpoint returned `ok`.
- [ ] Review Git status: impossible because the extracted project has no `.git` directory and Git is not installed in this environment.

The GitHub integration is not connected. A connection option was surfaced for the requested publication; this is not a connected account or a completed push.
