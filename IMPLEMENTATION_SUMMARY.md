# Implementation summary

This document replaces the original prototype completion notes, which described several integrations as complete even when defaults, evidence handling, or interfaces did not support those claims.

## Verified local behavior

- The offline pipeline runs the three bundled simulated scenarios.
- The orchestrator validates targets against the configured CIDR allowlist.
- Real scanner execution requires `AARTA_ALLOW_REAL_TOOLS=1` and remains untested without an authorized lab and local scanner binaries.
- Offline analysis does not fabricate CVE identifiers or CVSS scores. Bundled fixture attack chains are labeled simulated in reports and benchmark outputs.
- SQLite memory stores syntactically valid CVE IDs and supports in-memory tests.
- JSON/PDF reporting, four benchmark variants, and the Streamlit dashboard have local smoke coverage.

See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for verified checks and remaining environment-dependent work. See [README.md](README.md) for setup and run commands.
