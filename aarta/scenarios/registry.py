from .definitions import MockScenario
from ..schemas import PortRecord, ServiceRecord, VulnIndicator


_SCENARIOS = {
    "sqli_web_app": MockScenario(
        scenario_id="sqli_web_app",
        name="SQL Injection on Login Form",
        description="A web app exposes a vulnerable login endpoint with SQL injection indicators.",
        target="127.0.0.1",
        ports=[
            PortRecord(port=22, protocol="tcp", service="ssh", version="OpenSSH 8.2"),
            PortRecord(port=80, protocol="tcp", service="http", version="Apache 2.4.54"),
            PortRecord(port=3306, protocol="tcp", service="mysql", version="MySQL 5.7.41"),
        ],
        services=[
            ServiceRecord(hostname="localhost", ip_address="127.0.0.1"),
        ],
        vuln_indicators=[
            VulnIndicator(
                id="sqli-001",
                source="nikto",
                description="Login form parameter reflects SQL error patterns; possible injection point.",
                confidence=0.92,
            ),
            VulnIndicator(
                id="sqli-002",
                source="manual-hint",
                description="Authentication form appears to concatenate user input into query logic.",
                confidence=0.87,
            ),
            VulnIndicator(
                id="sqli-amb-001",
                source="nikto",
                description="Login endpoint returns inconsistent responses under malformed input, but evidence is ambiguous.",
                confidence=0.42,
            ),
        ],
        expected_attack_chains=[
            [
                "Enumerate login form and parameters",
                "Validate SQL injection with low-risk payloads",
                "Confirm database query manipulation",
                "Extract limited metadata or demonstrate auth bypass in lab context",
            ]
        ],
        expected_finding_ids=["sqli-001", "sqli-002"],
        known_false_positive_ids=["sqli-amb-001"],
        expected_gaps=["Need confirmation whether injection is error-based, boolean-based, or time-based."],
    ),
    "outdated_service_version": MockScenario(
        scenario_id="outdated_service_version",
        name="Outdated Web Service with Known CVE",
        description="A web service runs an outdated version with a likely public vulnerability path.",
        target="127.0.0.1",
        ports=[
            PortRecord(port=22, protocol="tcp", service="ssh", version="OpenSSH 7.4"),
            PortRecord(port=80, protocol="tcp", service="http", version="Apache httpd 2.4.49"),
        ],
        services=[
            ServiceRecord(hostname="localhost", ip_address="127.0.0.1"),
        ],
        vuln_indicators=[
            VulnIndicator(
                id="svc-001",
                source="nmap",
                description="Apache 2.4.49 appears vulnerable to a known path traversal / file disclosure issue in lab conditions.",
                confidence=0.9,
            ),
            VulnIndicator(
                id="svc-002",
                source="nikto",
                description="Directory enumeration reveals exposed admin endpoint and outdated server header.",
                confidence=0.84,
            ),
            VulnIndicator(
                id="svc-amb-001",
                source="nmap",
                description="A banner suggests a legacy module, but the response is inconsistent and may be a false lead.",
                confidence=0.38,
            ),
        ],
        expected_attack_chains=[
            [
                "Identify outdated Apache version",
                "Map reachable web paths and admin surface",
                "Leverage public CVE class weakness for file disclosure or traversal",
                "Use disclosed information to expand internal assessment",
            ]
        ],
        expected_finding_ids=["svc-001", "svc-002"],
        known_false_positive_ids=["svc-amb-001"],
        expected_gaps=["Need exact build, patch level, and whether the vulnerable module is enabled."],
    ),
    "network_misconfiguration": MockScenario(
        scenario_id="network_misconfiguration",
        name="Network Misconfiguration and Weak Services",
        description="Multiple exposed services and weak configuration create an attack path.",
        target="127.0.0.1",
        ports=[
            PortRecord(port=21, protocol="tcp", service="ftp", version="vsftpd 2.3.4"),
            PortRecord(port=139, protocol="tcp", service="netbios-ssn", version="Samba 3.6.25"),
            PortRecord(port=445, protocol="tcp", service="microsoft-ds", version="Samba 3.6.25"),
            PortRecord(port=8080, protocol="tcp", service="http-proxy", version="Tomcat 8.5"),
        ],
        services=[
            ServiceRecord(hostname="localhost", ip_address="127.0.0.1"),
        ],
        vuln_indicators=[
            VulnIndicator(
                id="net-001",
                source="nmap",
                description="Anonymous FTP access appears enabled or weakly restricted.",
                confidence=0.88,
            ),
            VulnIndicator(
                id="net-002",
                source="nmap",
                description="SMB service exposes legacy version with permissive share configuration.",
                confidence=0.9,
            ),
            VulnIndicator(
                id="net-003",
                source="nikto",
                description="Tomcat manager interface and default paths appear reachable from the network.",
                confidence=0.82,
            ),
            VulnIndicator(
                id="net-amb-001",
                source="nmap",
                description="A closed port occasionally responds with a misleading service string, likely a honeypot artifact.",
                confidence=0.31,
            ),
        ],
        expected_attack_chains=[
            [
                "Enumerate exposed network services",
                "Use anonymous or weakly configured FTP/SMB access to collect files",
                "Pivot through exposed management interface or share data",
                "Escalate assessment based on exposed internal configuration",
            ]
        ],
        expected_finding_ids=["net-001", "net-002", "net-003"],
        known_false_positive_ids=["net-amb-001"],
        expected_gaps=["Need verification of credential requirements and share permissions for SMB and Tomcat."],
    ),
}


def get_scenario(scenario_id: str) -> MockScenario:
    return _SCENARIOS[scenario_id]


def list_scenarios() -> list[MockScenario]:
    return list(_SCENARIOS.values())
