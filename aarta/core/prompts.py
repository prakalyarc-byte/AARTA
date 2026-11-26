"""
AARTA LLM Prompt Templates
Chain-of-thought templates for the Analysis Agent and Report Agent.
The CoT structure forces the LLM to reason step-by-step before outputting
structured JSON — empirically validated in the ablation study (Section 5.3).
"""

# ---------------------------------------------------------------------------
# Analysis Agent: Main Analysis Prompt (CoT variant)
# ---------------------------------------------------------------------------

ANALYSIS_PROMPT_COT = """You are a senior penetration testing analyst. You have received the following
scan and exploitation results from an automated red team assessment of an isolated lab environment.

## SCAN RESULTS
{scan_summary}

## EXPLOITATION RESULTS
{exploit_summary}

---

Your task is to perform a comprehensive vulnerability analysis. Think step by step before
producing your final structured output.

### STEP 1 — Enumerate and Validate Findings
List each identified vulnerability indicator. For each one:
- State whether the exploit result confirms, partially confirms, or leaves uncertain the vulnerability.
- Note any conflicting signals.

### STEP 2 — Assign CVSS v3.1 Scores
For each confirmed or partially confirmed vulnerability, assign a CVSS v3.1 base score.
Show your reasoning for each metric (AV, AC, PR, UI, S, C, I, A) before stating the vector string and score.

### STEP 3 — Construct Attack Chains
Identify combinations of vulnerabilities that an adversary could chain together.
For each chain, describe:
- The sequence of steps (with preconditions and outcomes at each step)
- The overall impact (confidentiality, integrity, availability)
- The likelihood of exploitation (high/medium/low)

### STEP 4 — Write Stakeholder Explanations
For each vulnerability, write:
(a) A technical summary for security engineers (2-3 sentences)
(b) An executive summary for non-technical stakeholders (1-2 sentences, no jargon)

### STEP 5 — Identify Gaps and Ambiguities
List any findings that require further investigation, additional scanning passes, or that
have low confidence scores warranting manual verification.

---

## OUTPUT FORMAT
After completing all reasoning steps above, output ONLY a valid JSON object with this schema:
{{
  "severity_assessments": [
    {{
      "vuln_indicator_id": "...",
      "cvss_v31_score": 7.5,
      "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
      "severity": "high",
      "justification": "...",
      "confidence": 0.85,
      "requires_further_investigation": false
    }}
  ],
  "attack_chains": [
    {{
      "chain_id": "CHAIN-001",
      "title": "...",
      "steps": [
        {{
          "step_number": 1,
          "vuln_indicator_id": "...",
          "description": "...",
          "technique": "...",
          "precondition": "...",
          "outcome": "..."
        }}
      ],
      "overall_impact": "...",
      "likelihood": "high",
      "attack_vector": "..."
    }}
  ],
  "explanation_blocks": [
    {{
      "vuln_indicator_id": "...",
      "technical_summary": "...",
      "executive_summary": "...",
      "owasp_category": "...",
      "cwe_reference": "...",
      "remediation_steps": ["..."],
      "references": ["..."]
    }}
  ],
  "gaps_and_ambiguities": ["..."]
}}
"""


# ---------------------------------------------------------------------------
# Analysis Agent: Direct Prompt variant (AARTA-NoCoT ablation)
# ---------------------------------------------------------------------------

ANALYSIS_PROMPT_DIRECT = """You are a senior penetration testing analyst. Analyze the following
scan and exploitation results and output a JSON vulnerability assessment.

## SCAN RESULTS
{scan_summary}

## EXPLOITATION RESULTS
{exploit_summary}

Output ONLY a valid JSON object with this schema:
{{
  "severity_assessments": [...],
  "attack_chains": [...],
  "explanation_blocks": [...],
  "gaps_and_ambiguities": [...]
}}
"""


# ---------------------------------------------------------------------------
# Report Agent: Remediation Prompt
# ---------------------------------------------------------------------------

REMEDIATION_PROMPT = """You are a senior application security engineer. For each vulnerability below,
map it to the relevant OWASP Testing Guide v4.2 category, the CWE entry, and provide
3-5 concrete, actionable remediation steps ordered by priority.

## VULNERABILITIES
{vulnerability_list}

Output ONLY a valid JSON object:
{{
  "remediations": [
    {{
      "vuln_indicator_id": "...",
      "owasp_category": "...",
      "cwe_reference": "...",
      "remediation_steps": ["1. ...", "2. ...", "3. ..."],
      "references": ["https://..."]
    }}
  ]
}}
"""


# ---------------------------------------------------------------------------
# Report Agent: Executive Summary Prompt
# ---------------------------------------------------------------------------

EXECUTIVE_SUMMARY_PROMPT = """You are a cybersecurity consultant writing an executive summary
for a penetration test report. Your audience is senior management with no technical background.

## ASSESSMENT FINDINGS
- Total vulnerabilities: {total_vulns}
- Critical: {critical_count}
- High: {high_count}
- Medium: {medium_count}
- Low: {low_count}
- Attack chains identified: {chain_count}
- Target: {target}
- Test duration: {duration}

Key findings:
{key_findings}

Write a 3-4 paragraph executive summary that:
1. States the overall security posture clearly
2. Highlights the most critical risks in business terms
3. Recommends immediate priority actions
4. Sets context for the detailed technical report

Output ONLY the executive summary text (no JSON wrapper).
"""
