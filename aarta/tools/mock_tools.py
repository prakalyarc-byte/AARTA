from typing import List
from ..schemas import PortRecord, VulnIndicator, ExploitResult, ExploitStatus
from ..scenarios.registry import get_scenario


def run_nmap_mock(target: str, scenario_id: str | None = None) -> List[PortRecord]:
    if scenario_id:
        return get_scenario(scenario_id).ports
    return [
        PortRecord(port=22, protocol="tcp", service="ssh", version="OpenSSH 7.2p2"),
        PortRecord(port=80, protocol="tcp", service="http", version="Apache 2.4.18"),
    ]


def run_nikto_mock(target: str, scenario_id: str | None = None) -> List[VulnIndicator]:
    if scenario_id:
        return get_scenario(scenario_id).vuln_indicators
    return [
        VulnIndicator(id="nikto-001", source="nikto",
                      description="Outdated Apache version with known CVE", confidence=0.8),
    ]


def run_sqlmap_mock(target: str, url: str, indicator_id: str = "sql-001") -> ExploitResult:
    return ExploitResult(
        indicator_id=indicator_id,
        status=ExploitStatus.NOT_ATTEMPTED,
        access_level=None,
        poc_reference=None,
    )


def nvd_lookup_mock(cve_id: str):
    return {"cve": cve_id, "cvss": 7.5}


def exploitdb_lookup_mock(cve_id: str):
    return {"cve": cve_id, "poc": False}
