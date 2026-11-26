from pathlib import Path
from datetime import datetime

from ..schemas import SharedContext, ServiceRecord, ScanMetadata, ScanPhase
from ..tools.mock_tools import run_nmap_mock, run_nikto_mock
from ..logging_utils import setup_logging
from ..utils.helpers import new_scan_id


class ReconAgent:
    def __init__(self):
        self.logger = setup_logging(Path(__file__).resolve().parent.parent / "aarta.log")

    def run(self, ctx: SharedContext, mode: str = "mock") -> SharedContext:
        # Initialize metadata if not present (Phase 1 enrichment)
        if not ctx.metadata:
            try:
                from ..utils.helpers import new_scan_id
                ctx.metadata = ScanMetadata(
                    scan_id=new_scan_id(),
                    target=ctx.target,
                    start_time=datetime.utcnow()
                )
            except ImportError:
                ctx.metadata = ScanMetadata(
                    scan_id=f"scan-{ctx.scenario_id or 'adhoc'}",
                    target=ctx.target,
                    start_time=datetime.utcnow()
                )
        
        ctx.metadata.phase = ScanPhase.RECON
        
        self.logger.info("Recon started target=%s scenario=%s mode=%s", ctx.target, ctx.scenario_id or "ad-hoc", mode)
        # Use real tools if mode is "real" and tools are available
        if mode == "real":
            try:
                from ..tools.nmap_tool import run_nmap
                from ..tools.nikto_tool import run_nikto
                
                # Run real Nmap
                service_record = run_nmap(ctx.target)
                if not service_record.raw_nmap_xml:
                    raise RuntimeError("Nmap did not return a valid scan result; check installation and lab reachability.")
                ctx.ports = service_record.ports or []
                ctx.services = [service_record]
                
                # Run real Nikto on discovered HTTP services
                vulns = []
                for port in ctx.ports:
                    if port.service and 'http' in port.service.lower():
                        ssl = port.service.lower() == 'https'
                        port_num = 443 if ssl else 80
                        found = run_nikto(ctx.target, port=port_num, ssl=ssl)
                        vulns.extend(found)
                ctx.vuln_indicators = vulns
                
            except Exception as e:
                self.logger.exception("Real reconnaissance failed; no simulated findings will be substituted.")
                ctx.abort = True
                ctx.abort_reason = f"Real reconnaissance failed: {e}"
                if ctx.metadata:
                    ctx.metadata.phase = ScanPhase.ERROR
        else:
            # Use mock tools
            ports = run_nmap_mock(ctx.target, scenario_id=ctx.scenario_id)
            ctx.ports = ports
            # Translate ports to services
            ctx.services = [ServiceRecord(name=p.service or "", port=p.port, product=p.service, version=p.version) for p in ports]
            vulns = run_nikto_mock(ctx.target, scenario_id=ctx.scenario_id)
            ctx.vuln_indicators = vulns
        
        self.logger.info("Recon completed ports=%d vulns=%d", len(ctx.ports), len(ctx.vuln_indicators))
        return ctx
