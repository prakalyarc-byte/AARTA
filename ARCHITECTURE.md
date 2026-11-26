# Architecture

## Assessment flow

The orchestrator drives a deterministic state graph: `recon → analysis → gating → exploit → analysis_post → report`. The gating stage may send execution back to reconnaissance once when a high-confidence chain calls for more context. A single-agent research variant selects a shorter path.

```mermaid
stateDiagram-v2
    [*] --> ScopeValidation
    ScopeValidation --> Recon
    Recon --> Analysis
    Analysis --> Gating
    Gating --> Recon: high confidence / first pass
    Gating --> Validation: otherwise
    Validation --> PostAnalysis
    PostAnalysis --> Report
    Report --> [*]
```

## Shared data

Agents exchange Pydantic models from `aarta/schemas.py` through `SharedContext`. Recon populates ports, services, and findings. Analysis produces attack chains, severity assessments, explanations, and evidence gaps. Validation records each candidate as success, failure, skipped, or not attempted. Reporting serializes the context and creates JSON/PDF artifacts.

## Scope and execution modes

All assessment modes pass the backend scope validator. The default allowlist is `127.0.0.1/32`. Real security tools additionally require `AARTA_ALLOW_REAL_TOOLS=1`; target authorization is configured through `AARTA_ALLOWED_SUBNETS`. Tool wrappers validate scope themselves as defense in depth. Failed real scans are recorded as errors and are never replaced with mock findings.

## RAG and memory

The analysis agent builds a per-assessment RAG context. Verified CVE data can come from the NVD API. Historical records come from the SQLite `ScanMemory` store and include prior CVE sets and CVSS values when present. Mock scenario observations are not labeled as NVD records. Retrieved text and scanner output are untrusted evidence and cannot change system instructions.

Mock scenario history uses stable SHA-256-derived keys. Persistent SQLite files default to `~/.aarta/scans.db`; tests can use a shared in-memory SQLite URI.

## Reporting

The report agent emits JSON with assessment metadata, services, findings, evidence, confidence, severity, validation results, chains, explanations, gaps, execution path, and simulated-mode labels. PDF output summarizes the same assessment. User-controlled text is escaped before it is passed to ReportLab markup parsing.
