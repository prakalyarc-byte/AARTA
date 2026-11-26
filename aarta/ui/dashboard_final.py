"""
AARTA — Final Dashboard
Run: streamlit run dashboard_final.py
Place this file at: aarta/ui/dashboard_final.py
"""
import sys
import os
import json
import tempfile
import csv
from pathlib import Path
from datetime import datetime
from html import escape as html_escape

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import streamlit as st

# ── imports ──────────────────────────────────────────────────────────────────
try:
    from aarta.schemas import ScanPhase, SharedContext, ScanMetadata, ExploitStatus
    from aarta.config import AARTAConfig, get_variant_config, ALLOW_REAL_TOOLS, ALLOW_REAL_LLM
    from aarta.orchestrator import Orchestrator
    from aarta.scenarios.registry import list_scenarios
    IMPORTS_OK = True
except ImportError as e:
    IMPORTS_OK = False
    _import_err = str(e)

# ── page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="AARTA",
    page_icon="🔴",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── styling ───────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Barlow:wght@400;600;700&display=swap');

html, body, [class*="css"] { font-family: 'Barlow', sans-serif; }

.aarta-title {
    font-family: 'Share Tech Mono', monospace;
    font-size: 2.6rem;
    color: #e94560;
    letter-spacing: 0.08em;
    line-height: 1;
    margin-bottom: 0;
}
.aarta-sub {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.8rem;
    color: #555;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    margin-top: 0.2rem;
    margin-bottom: 1.8rem;
}
.stat-card {
    background: #0f0f0f;
    border: 1px solid #1e1e1e;
    border-left: 3px solid #e94560;
    padding: 1rem 1.2rem;
    border-radius: 4px;
    margin-bottom: 0.5rem;
}
.stat-label {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    color: #666;
    text-transform: uppercase;
    letter-spacing: 0.1em;
}
.stat-value {
    font-size: 1.6rem;
    font-weight: 700;
    color: #e94560;
    line-height: 1.2;
}
.phase-pill {
    display: inline-block;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.72rem;
    background: #1a1a1a;
    border: 1px solid #333;
    color: #aaa;
    padding: 0.25rem 0.7rem;
    border-radius: 2px;
    margin: 0.15rem;
    letter-spacing: 0.05em;
}
.phase-pill.active {
    background: #e94560;
    border-color: #e94560;
    color: white;
}
.vuln-row {
    background: #0a0a0a;
    border: 1px solid #1a1a1a;
    border-left: 3px solid #333;
    padding: 0.8rem 1rem;
    border-radius: 3px;
    margin-bottom: 0.4rem;
}
.vuln-row.high   { border-left-color: #e67e22; }
.vuln-row.critical { border-left-color: #c0392b; }
.vuln-row.medium { border-left-color: #f1c40f; }
.vuln-row.low    { border-left-color: #27ae60; }
.badge {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.68rem;
    padding: 0.15rem 0.5rem;
    border-radius: 2px;
    margin-right: 0.3rem;
}
.badge-source { background: #1a1a2e; color: #7090ff; border: 1px solid #2a2a4e; }
.badge-conf   { background: #1a2e1a; color: #70c070; border: 1px solid #2a4e2a; }
.badge-cve    { background: #2e1a1a; color: #ff7070; border: 1px solid #4e2a2a; }
.chain-box {
    background: #080808;
    border: 1px solid #1e1e1e;
    padding: 1rem 1.2rem;
    border-radius: 4px;
    margin-bottom: 0.8rem;
}
.step-line {
    display: flex;
    align-items: flex-start;
    gap: 0.8rem;
    padding: 0.5rem 0;
    border-bottom: 1px solid #111;
}
.step-num {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
    color: #e94560;
    min-width: 1.5rem;
    padding-top: 0.1rem;
}
.step-body { flex: 1; font-size: 0.9rem; color: #ccc; }
.step-tech {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.7rem;
    color: #888;
    margin-top: 0.2rem;
}
.exploit-row {
    background: #0a0a0a;
    border: 1px solid #1a1a1a;
    padding: 0.7rem 1rem;
    border-radius: 3px;
    margin-bottom: 0.3rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.status-success { color: #27ae60; font-weight: 700; }
.status-failure { color: #e74c3c; font-weight: 700; }
.status-skipped { color: #888; }
.status-not_attempted { color: #555; }
.section-head {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
    color: #555;
    text-transform: uppercase;
    letter-spacing: 0.15em;
    border-bottom: 1px solid #1a1a1a;
    padding-bottom: 0.4rem;
    margin: 1.2rem 0 0.8rem 0;
}
.gap-item {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.8rem;
    color: #aaa;
    padding: 0.4rem 0.8rem;
    background: #0a0a0a;
    border-left: 2px solid #333;
    margin-bottom: 0.3rem;
}
.json-download {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.8rem;
}
.scan-id-box {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.78rem;
    color: #666;
    background: #0a0a0a;
    padding: 0.4rem 0.8rem;
    border-radius: 2px;
    border: 1px solid #1a1a1a;
    display: inline-block;
    margin-bottom: 1rem;
}
</style>
""", unsafe_allow_html=True)

# ── header ────────────────────────────────────────────────────────────────────
st.markdown('<div class="aarta-title">// AARTA</div>', unsafe_allow_html=True)
st.markdown('<div class="aarta-sub">Agentic AI Red Team Automation · Security Assessment Platform</div>', unsafe_allow_html=True)

if not IMPORTS_OK:
    st.error(f"Import error: {_import_err}")
    st.code("pip install pydantic anthropic streamlit reportlab")
    st.stop()

# ── sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### ⚙️ Pipeline Config")

    variant = st.selectbox(
        "Variant",
        ["AARTA", "AARTA-NoCoT", "AARTA-NoGating", "AARTA-SingleAgent"],
        help="Full pipeline / ablation variants"
    )

    use_real_llm = st.checkbox(
        "Use Real LLM (Anthropic)",
        value=False,
        help="Requires ANTHROPIC_API_KEY env var"
    )

    if use_real_llm and not ALLOW_REAL_LLM:
        st.warning("Real LLM calls are disabled. Set AARTA_ALLOW_REAL_LLM=1 to permit the optional provider.")
    elif use_real_llm:
        key_set = bool(os.getenv("ANTHROPIC_API_KEY"))
        if key_set:
            st.success("✓ API key detected")
        else:
            st.warning("⚠ ANTHROPIC_API_KEY not set")

    use_real_tools = st.checkbox(
        "Run authorized lab tools (Nmap / Nikto / SQLMap)",
        value=False,
        disabled=not ALLOW_REAL_TOOLS,
        help="Mock mode is the default. Enable tools in the environment and allowlist the lab CIDR before this option is available.",
    )
    if not ALLOW_REAL_TOOLS:
        st.caption("Real tools are disabled. Configure AARTA_ALLOW_REAL_TOOLS=1 and AARTA_ALLOWED_SUBNETS to enable authorized lab runs.")
    elif use_real_tools:
        st.warning("Real scans will run against the entered target. Confirm written authorization and isolated lab scope.")

    confidence_threshold = st.slider("Confidence Threshold", 0.0, 1.0, 0.75, 0.05)

    st.markdown("---")
    st.markdown("### 📋 Variant Summary")
    cot_on  = variant != "AARTA-NoCoT"
    gate_on = variant != "AARTA-NoGating"
    sa_mode = variant == "AARTA-SingleAgent"
    st.write(f"{'🟢' if cot_on  else '🔴'} Chain-of-Thought: {'ON' if cot_on else 'OFF'}")
    st.write(f"{'🟢' if gate_on else '🔴'} Exploit Gating:   {'ON' if gate_on else 'OFF'}")
    st.write(f"{'🟡' if sa_mode else '🟢'} Single Agent:     {'ON' if sa_mode else 'OFF'}")

    st.markdown("---")
    st.caption("⚠️ Authorized lab targets only. 127.x / 192.168.x / 10.x")

# ── tabs ──────────────────────────────────────────────────────────────────────
tab_overview, tab_analytics, tab_run, tab_results, tab_chains, tab_exploits, tab_report = st.tabs([
    "Overview",
    "Analytics",
    "🚀 Run Scan",
    "📊 Findings",
    "🔗 Attack Chains",
    "💥 Exploit Results",
    "📄 Full Report",
])

# ============================================================
# TAB 1 — RUN SCAN
# ============================================================
with tab_overview:
    st.markdown("### AARTA research workspace")
    st.caption("Mock-first, authorized-lab research for agent orchestration and evidence-grounded assessment.")
    overview_ctx = st.session_state.get("ctx")
    if overview_ctx is None:
        st.info("No assessment has run in this session. Start with a bundled mock scenario to explore the workflow.")
    else:
        overview_cols = st.columns(4)
        overview_cols[0].metric("Latest status", "Error" if overview_ctx.abort else "Complete")
        overview_cols[1].metric("Findings", len(overview_ctx.vuln_indicators))
        overview_cols[2].metric("Attack chains", len(overview_ctx.attack_chains))
        overview_cols[3].metric("Stages", len(overview_ctx.execution_path))
        st.markdown("**Latest assessment**")
        st.write({
            "scan_id": overview_ctx.metadata.scan_id if overview_ctx.metadata else "unknown",
            "target": overview_ctx.target,
            "scenario": overview_ctx.scenario_id or "ad-hoc",
            "mode": "simulated" if overview_ctx.metadata and overview_ctx.metadata.notes == "mode=mock" else "authorized-lab",
            "execution_path": overview_ctx.execution_path,
            "error": overview_ctx.abort_reason,
        })
    session_history = st.session_state.get("assessment_history", [])
    st.markdown("**Recent assessments in this browser session**")
    if session_history:
        st.dataframe(session_history, use_container_width=True, hide_index=True)
    else:
        st.caption("Session history is empty. The dashboard does not persist assessment history.")

with tab_run:
    st.markdown('<div class="section-head">Target Configuration</div>', unsafe_allow_html=True)

    mode_choice = st.radio("Mode", ["Sample Scenario", "Lab IP"], horizontal=True)

    ALL_SCENARIOS = [scenario.scenario_id for scenario in list_scenarios()]

    if mode_choice == "Sample Scenario":
        scenario_id = st.selectbox("Scenario", ALL_SCENARIOS)
        target = "127.0.0.1"
        st.caption(f"Target locked to `127.0.0.1` for scenario mode")
    else:
        target = st.text_input("Target IP", value="127.0.0.1")
        scenario_id = None

    # config preview
    st.markdown('<div class="section-head">Active Configuration</div>', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(f'<div class="stat-card"><div class="stat-label">Target</div><div class="stat-value" style="font-size:1rem">{html_escape(target)}</div></div>', unsafe_allow_html=True)
    c2.markdown(f'<div class="stat-card"><div class="stat-label">Variant</div><div class="stat-value" style="font-size:1rem">{html_escape(variant)}</div></div>', unsafe_allow_html=True)
    llm_mode = "Real" if use_real_llm and ALLOW_REAL_LLM and os.getenv("ANTHROPIC_API_KEY") else "Mock"
    c3.markdown(f'<div class="stat-card"><div class="stat-label">LLM</div><div class="stat-value" style="font-size:1rem">{llm_mode}</div></div>', unsafe_allow_html=True)
    c4.markdown(f'<div class="stat-card"><div class="stat-label">Confidence</div><div class="stat-value" style="font-size:1rem">{confidence_threshold:.2f}</div></div>', unsafe_allow_html=True)

    st.markdown("")
    if st.button("▶  Start Assessment", type="primary", use_container_width=True):
        cfg = get_variant_config(variant) if variant != "AARTA" else AARTAConfig()
        cfg.gating.confidence_threshold = confidence_threshold

        pipeline = Orchestrator(
            cfg=cfg,
            use_real_llm=use_real_llm,
            single_agent=(variant == "AARTA-SingleAgent"),
            variant_name=variant,
        )

        progress = st.progress(0)
        status = st.status("Initializing assessment...", expanded=True)
        state_labels = {
            "recon": "Reconnaissance",
            "analysis": "Vulnerability analysis",
            "gating": "Validation gate",
            "exploit": "Safe validation",
            "analysis_post": "Post-validation analysis",
            "report": "Report generation",
        }
        completed_states = [0]

        def on_stage(state_name):
            completed_states[0] += 1
            label = state_labels.get(state_name, state_name)
            status.update(label=f"Running: {label}", state="running")
            progress.progress(min(95, int(95 * completed_states[0] / len(state_labels))))

        try:
            if use_real_tools and scenario_id:
                raise ValueError("Choose Lab IP mode for a real tool run. Bundled scenarios are simulation-only.")
            out_dir = tempfile.mkdtemp()
            out_json = os.path.join(out_dir, "aarta_report.json")
            out_pdf  = os.path.join(out_dir, "aarta_report.pdf")

            ctx = pipeline.run_pipeline(
                target=target,
                mode="real" if use_real_tools else "mock",
                scenario_id=scenario_id,
                out_json=out_json,
                out_pdf=out_pdf,
                progress_callback=on_stage,
            )

            # store report paths on context for download tab
            ctx.json_report_path = out_json
            ctx.pdf_report_path  = out_pdf

            progress.progress(100)
            status.update(label="Assessment complete", state="complete")

            st.session_state["ctx"] = ctx
            st.session_state["out_json"] = out_json
            st.session_state["out_pdf"]  = out_pdf
            history_rows = st.session_state.setdefault("assessment_history", [])
            history_rows.insert(0, {
                "scan_id": ctx.metadata.scan_id if ctx.metadata else "unknown",
                "scenario": scenario_id or "ad-hoc",
                "target": target,
                "status": "error" if ctx.abort else "complete",
                "findings": len(ctx.vuln_indicators),
            })
            st.session_state["assessment_history"] = history_rows[:10]

            # ── summary strip ──
            st.markdown('<div class="section-head">Scan Summary</div>', unsafe_allow_html=True)
            s1, s2, s3, s4, s5 = st.columns(5)

            mid = ctx.metadata
            s1.markdown(f'<div class="stat-card"><div class="stat-label">Scan ID</div><div class="stat-value" style="font-size:0.8rem">{mid.scan_id[:16]}…</div></div>', unsafe_allow_html=True)

            duration = ""
            if mid.end_time:
                duration = f"{(mid.end_time - mid.start_time).total_seconds():.1f}s"
            s2.markdown(f'<div class="stat-card"><div class="stat-label">Duration</div><div class="stat-value">{duration}</div></div>', unsafe_allow_html=True)
            s3.markdown(f'<div class="stat-card"><div class="stat-label">Vulns Found</div><div class="stat-value">{len(ctx.vuln_indicators)}</div></div>', unsafe_allow_html=True)
            s4.markdown(f'<div class="stat-card"><div class="stat-label">Attack Chains</div><div class="stat-value">{len(ctx.attack_chains)}</div></div>', unsafe_allow_html=True)
            s5.markdown(f'<div class="stat-card"><div class="stat-label">Exploit Results</div><div class="stat-value">{len(ctx.exploit_results)}</div></div>', unsafe_allow_html=True)

            # execution path
            st.markdown('<div class="section-head">Pipeline Execution Path</div>', unsafe_allow_html=True)
            pills = "".join(
                f'<span class="phase-pill active">{p}</span>' for p in ctx.execution_path
            )
            st.markdown(pills, unsafe_allow_html=True)

            st.info("Switch to the tabs above to explore findings, attack chains, exploit results, and download the full report.")

        except PermissionError as e:
            progress.empty(); status.update(label=f"Scope violation: {e}", state="error")
            st.error(f"🚫 Scope violation: {e}")
        except Exception as e:
            progress.empty(); status.update(label=f"Pipeline error: {e}", state="error")
            st.error(f"❌ Pipeline error: {e}")
            with st.expander("Traceback"):
                import traceback
                st.code(traceback.format_exc())

# ============================================================
# TAB 2 — FINDINGS
# ============================================================
with tab_results:
    ctx = st.session_state.get("ctx")

    if ctx is None:
        st.info("Run an assessment first.")
    else:
        mid = ctx.metadata
        st.markdown(f'<div class="scan-id-box">SCAN {html_escape(mid.scan_id)} · {html_escape(mid.target)} · variant={html_escape(mid.scan_variant or "AARTA")}</div>', unsafe_allow_html=True)

        # ── metadata row ──
        st.markdown('<div class="section-head">Scan Metadata</div>', unsafe_allow_html=True)
        m1, m2, m3, m4 = st.columns(4)
        m1.write(f"**Phase** `{mid.phase.value if hasattr(mid.phase,'value') else mid.phase}`")
        m2.write(f"**Start** `{mid.start_time.strftime('%H:%M:%S')}`")
        if mid.end_time:
            m3.write(f"**End** `{mid.end_time.strftime('%H:%M:%S')}`")
            m4.write(f"**Duration** `{(mid.end_time - mid.start_time).total_seconds():.2f}s`")

        # ── vulnerabilities ──
        st.markdown('<div class="section-head">Vulnerability Indicators</div>', unsafe_allow_html=True)

        if not ctx.vuln_indicators:
            st.write("No vulnerabilities found.")
        else:
            for v in ctx.vuln_indicators:
                sev = str(getattr(v.preliminary_severity, 'value', v.preliminary_severity)).lower()
                sev_class = sev if sev in ("critical","high","medium","low") else ""
                conf_pct = f"{v.confidence:.0%}"
                badges = f'<span class="badge badge-source">{html_escape(v.source)}</span>'
                badges += f'<span class="badge badge-conf">conf {conf_pct}</span>'
                if v.cve_id:
                    badges += f'<span class="badge badge-cve">{html_escape(v.cve_id)}</span>'

                st.markdown(f"""
<div class="vuln-row {sev_class}">
  <div style="font-size:0.85rem;font-weight:600;color:#ddd;margin-bottom:0.3rem">
    <span style="font-family:'Share Tech Mono',monospace;color:#e94560">[{html_escape(v.id)}]</span>
    &nbsp;{html_escape(v.description or '—')}
  </div>
  <div>{badges}</div>
</div>
""", unsafe_allow_html=True)
                if v.affected_service or v.affected_port or v.raw_evidence:
                    st.caption(
                        f"Affected: {v.affected_service or 'unknown'}{':' + str(v.affected_port) if v.affected_port else ''} · "
                        f"Evidence: {v.raw_evidence or 'No raw scanner evidence supplied.'}"
                    )
                st.caption(
                    "Remediation: "
                    + next(
                        (step for explanation in ctx.explanations if explanation.vuln_indicator_id == v.id for step in explanation.remediation_steps),
                        "No finding-specific remediation is configured. Review vendor guidance, apply a supported fix or hardening change, then retest in the authorized lab.",
                    )
                )

        # ── severity assessments ──
        st.markdown('<div class="section-head">Severity Assessments</div>', unsafe_allow_html=True)
        if not ctx.severity_assessments:
            st.write("No severity assessments yet.")
        else:
            for sa in ctx.severity_assessments:
                cvss = sa.cvss_v31_score or sa.cvss_base or "N/A"
                sev  = str(getattr(sa.severity, 'value', sa.severity))
                color = {"critical":"#c0392b","high":"#e67e22","medium":"#f1c40f","low":"#27ae60"}.get(sev.lower(), "#888")
                st.markdown(f"""
<div style="background:#0a0a0a;border:1px solid #1a1a1a;border-left:3px solid {color};
            padding:0.7rem 1rem;border-radius:3px;margin-bottom:0.3rem">
  <span style="font-family:'Share Tech Mono',monospace;color:#888;font-size:0.75rem">{html_escape(sa.vuln_indicator_id)}</span>
  &nbsp;&nbsp;
  <span style="color:{color};font-weight:700;font-size:0.9rem">{sev.upper()}</span>
  &nbsp;&nbsp;
  <span style="font-family:'Share Tech Mono',monospace;color:#aaa;font-size:0.8rem">CVSS {cvss}</span>
  <div style="color:#999;font-size:0.82rem;margin-top:0.3rem">{html_escape(sa.justification)}</div>
</div>
""", unsafe_allow_html=True)

        # ── gaps ──
        if ctx.gaps:
            st.markdown('<div class="section-head">Evidence Gaps / Ambiguities</div>', unsafe_allow_html=True)
            for g in ctx.gaps:
                st.markdown(f'<div class="gap-item">↳ {html_escape(g)}</div>', unsafe_allow_html=True)

        # ── memory delta ──
        if ctx.scan_delta and ctx.scan_delta.get("prior_scan_date"):
            st.markdown('<div class="section-head">Memory Delta (vs prior scan)</div>', unsafe_allow_html=True)
            d = ctx.scan_delta
            dc1, dc2, dc3 = st.columns(3)
            dc1.metric("Prior Scan Date", d["prior_scan_date"])
            dc2.metric("New CVEs", len(d.get("new_cves", [])))
            dc3.metric("Removed CVEs", len(d.get("removed_cves", [])))
            if d.get("new_cves"):
                st.write("New:", ", ".join(d["new_cves"]))

# ============================================================
# TAB 3 — ATTACK CHAINS
# ============================================================
with tab_chains:
    ctx = st.session_state.get("ctx")

    if ctx is None:
        st.info("Run an assessment first.")
    elif not ctx.attack_chains:
        st.info("No attack chains identified in this scan.")
    else:
        st.markdown(f'<div class="section-head">{len(ctx.attack_chains)} Attack Chain(s) Identified</div>', unsafe_allow_html=True)

        for i, chain in enumerate(ctx.attack_chains, 1):
            conf = getattr(chain, "confidence", 0.0)
            likelihood = getattr(chain, "likelihood", "unknown")
            impact = getattr(chain, "overall_impact", "unknown")

            with st.expander(f"Chain {i} — {chain.title}  [{likelihood.upper()} likelihood · {conf:.0%} confidence]", expanded=(i == 1)):
                col_a, col_b, col_c = st.columns(3)
                col_a.metric("Overall Impact", impact)
                col_b.metric("Likelihood",    likelihood)
                col_c.metric("Confidence",    f"{conf:.0%}")

                if chain.steps:
                    st.markdown("**Steps**")
                    for step in chain.steps:
                        if isinstance(step, str):
                            st.markdown(f'<div class="step-line"><span class="step-num">→</span><span class="step-body">{html_escape(step)}</span></div>', unsafe_allow_html=True)
                        else:
                            num   = getattr(step, "step_number", "?")
                            desc  = getattr(step, "description", "")
                            tech  = getattr(step, "technique", "")
                            out   = getattr(step, "outcome", "")
                            pre   = getattr(step, "precondition", "")
                            vid   = getattr(step, "vuln_indicator_id", "")
                            st.markdown(f"""
<div class="step-line">
  <span class="step-num">{num:02d}</span>
  <span class="step-body">
    {html_escape(str(desc))}
    <div class="step-tech">
      tech=<strong>{html_escape(str(tech))}</strong>
      {"· pre=" + html_escape(str(pre)) if pre else ""}
      {"· vuln=" + html_escape(str(vid)) if vid else ""}
    </div>
    <div style="font-size:0.8rem;color:#666;margin-top:0.1rem">↳ {html_escape(str(out))}</div>
  </span>
</div>
""", unsafe_allow_html=True)

                if getattr(chain, "attack_vector", None):
                    st.caption(f"MITRE ATT&CK vector: {chain.attack_vector}")

# ============================================================
# TAB 4 — EXPLOIT RESULTS
# ============================================================
with tab_exploits:
    ctx = st.session_state.get("ctx")

    if ctx is None:
        st.info("Run an assessment first.")
    elif not ctx.exploit_results:
        st.info("No exploit results recorded.")
    else:
        st.markdown(f'<div class="section-head">{len(ctx.exploit_results)} Exploit Attempt(s)</div>', unsafe_allow_html=True)

        STATUS_COLOR = {
            "success":       "#27ae60",
            "failure":       "#e74c3c",
            "skipped":       "#888",
            "not_attempted": "#444",
        }

        for r in ctx.exploit_results:
            raw_status = r.status
            status_str = raw_status.value if hasattr(raw_status, "value") else str(raw_status)
            color = STATUS_COLOR.get(status_str.lower(), "#888")
            vid   = html_escape(r.vuln_indicator_id or r.indicator_id or "—")
            tech  = html_escape(r.technique or "—")
            access = html_escape(r.access_level or r.access or "—")
            cvss  = r.cvss_base_score or "—"
            note  = html_escape(r.notes or r.skipped_reason or "")

            st.markdown(f"""
<div class="exploit-row">
  <div>
    <span style="font-family:'Share Tech Mono',monospace;color:#e94560;font-size:0.8rem">{vid}</span>
    &nbsp;&nbsp;
    <span style="color:#aaa;font-size:0.82rem">tech={tech} · access={access} · cvss={cvss}</span>
    {"<div style='font-size:0.75rem;color:#666;margin-top:0.2rem'>" + note + "</div>" if note else ""}
  </div>
  <div>
    <span style="font-family:'Share Tech Mono',monospace;font-size:0.85rem;font-weight:700;color:{color}">
      {status_str.upper()}
    </span>
  </div>
</div>
""", unsafe_allow_html=True)

# ============================================================
# TAB 5 — FULL REPORT
# ============================================================
with tab_analytics:
    st.markdown("### Assessment analytics")
    analytics_ctx = st.session_state.get("ctx")
    if analytics_ctx is not None:
        severity_counts = {}
        for assessment in analytics_ctx.severity_assessments:
            severity = str(getattr(assessment.severity, "value", assessment.severity)).lower()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        if severity_counts:
            st.caption("Severity counts reflect classifications returned by the active pipeline; unknown values remain visible.")
            st.bar_chart({"Assessments": severity_counts})
        else:
            st.info("No severity classifications are available for the latest assessment.")
    else:
        st.info("Run an assessment to see its severity distribution.")

    benchmark_csv = Path(__file__).resolve().parents[2] / "benchmark_output" / "benchmark_results.csv"
    st.markdown("### Simulated benchmark comparisons")
    if benchmark_csv.exists():
        with benchmark_csv.open("r", encoding="utf-8", newline="") as handle:
            benchmark_rows = list(csv.DictReader(handle))
        summaries = [row for row in benchmark_rows if row.get("scenario_id") == "ALL"]
        if summaries:
            st.caption("Bundled scenarios only. These are simulated fixture results, not live detection metrics.")
            st.dataframe(summaries, use_container_width=True, hide_index=True)
            chart_rows = {
                row["variant"]: {
                    "Detection recall": float(row["detection_rate"]),
                    "Known-negative rate": float(row["false_positive_rate"]),
                    "Exact chain accuracy": float(row["attack_chain_accuracy"]),
                }
                for row in summaries
            }
            st.bar_chart(chart_rows)
    else:
        st.info("No benchmark output found. Run `python -m aarta.benchmark --output-dir benchmark_output` to generate one.")

with tab_report:
    ctx      = st.session_state.get("ctx")
    out_json = st.session_state.get("out_json")
    out_pdf  = st.session_state.get("out_pdf")

    if ctx is None:
        st.info("Run an assessment first.")
    else:
        st.markdown('<div class="section-head">Download Outputs</div>', unsafe_allow_html=True)

        col_j, col_p = st.columns(2)

        # JSON download
        with col_j:
            if out_json and os.path.exists(out_json):
                with open(out_json, "rb") as f:
                    st.download_button(
                        label="⬇  Download JSON Report",
                        data=f,
                        file_name=f"aarta_{ctx.metadata.scan_id[:8]}.json",
                        mime="application/json",
                        use_container_width=True,
                    )
            else:
                st.caption("JSON not yet generated.")

        # PDF download
        with col_p:
            if out_pdf and os.path.exists(out_pdf):
                with open(out_pdf, "rb") as f:
                    st.download_button(
                        label="⬇  Download PDF Report",
                        data=f,
                        file_name=f"aarta_{ctx.metadata.scan_id[:8]}.pdf",
                        mime="application/pdf",
                        use_container_width=True,
                    )
            else:
                st.caption("PDF not yet generated.")

        # ── inline JSON preview ──
        st.markdown('<div class="section-head">JSON Report Preview</div>', unsafe_allow_html=True)
        if out_json and os.path.exists(out_json):
            with open(out_json) as f:
                report_data = json.load(f)
            st.json(report_data)
        else:
            # build minimal inline from ctx
            report_data = {
                "scan_id": ctx.metadata.scan_id,
                "target": ctx.metadata.target,
                "variant": ctx.metadata.scan_variant or "AARTA",
                "phase": str(ctx.metadata.phase),
                "start_time": ctx.metadata.start_time.isoformat(),
                "end_time": ctx.metadata.end_time.isoformat() if ctx.metadata.end_time else None,
                "execution_path": ctx.execution_path,
                "findings": [
                    {"id": v.id, "source": v.source, "description": v.description, "confidence": v.confidence}
                    for v in ctx.vuln_indicators
                ],
                "exploit_results": [
                    {
                        "vuln_indicator_id": r.vuln_indicator_id,
                        "status": r.status.value if hasattr(r.status, "value") else str(r.status),
                        "technique": r.technique,
                        "access_level": r.access_level,
                        "cvss_base_score": r.cvss_base_score,
                    }
                    for r in ctx.exploit_results
                ],
                "attack_chains": [
                    {
                        "chain_id": c.chain_id,
                        "title": c.title,
                        "likelihood": c.likelihood,
                        "confidence": c.confidence,
                        "overall_impact": c.overall_impact,
                        "steps": [
                            s if isinstance(s, str)
                            else {"step": s.step_number, "description": s.description, "technique": s.technique}
                            for s in c.steps
                        ],
                    }
                    for c in ctx.attack_chains
                ],
                "severity_assessments": [
                    {
                        "vuln_indicator_id": sa.vuln_indicator_id,
                        "severity": str(getattr(sa.severity,'value',sa.severity)),
                        "cvss": sa.cvss_v31_score or sa.cvss_base,
                        "justification": sa.justification,
                        "confidence": sa.confidence,
                    }
                    for sa in ctx.severity_assessments
                ],
                "gaps": ctx.gaps,
            }
            st.json(report_data)

# ── footer ────────────────────────────────────────────────────────────────────
st.markdown("""
<div style="text-align:center;color:#333;font-family:'Share Tech Mono',monospace;
            font-size:0.7rem;letter-spacing:0.1em;margin-top:2rem;padding-top:1rem;
            border-top:1px solid #1a1a1a">
  AARTA · AUTHORIZED LAB USE ONLY · ANTHROPIC CLAUDE BACKEND
</div>
""", unsafe_allow_html=True)
