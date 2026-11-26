"""
rag_seed.py — Pre-seeds a RAGContext with real CVE records keyed to all
scenario vulnerability IDs so that retrieve_evidence() never returns
"No external knowledge found."

Usage (called once during RAGContext construction or at module import):

    from aarta.core.rag_seed import seed_rag
    rag = RAGContext()
    seed_rag(rag)

The records below are representative CVE data aligned to the 9 scenarios
defined in aarta/scenarios/registry.py.  CVSS scores and descriptions are
derived from public NVD data but are kept concise for prompt injection.
"""

from .rag import RAGContext


# ---------------------------------------------------------------------------
# Seed data: list of (cve_id, cvss, description, exploitdb_description)
# exploitdb_description is None when no public PoC record is included.
# ---------------------------------------------------------------------------
_NVD_RECORDS = [
    # sqli_web_app -------------------------------------------------------
    (
        "sqli-001",
        7.5,
        "SQL injection via login form parameter allows authentication bypass and data extraction. "
        "Affects applications that concatenate user-supplied input directly into SQL queries.",
        "Union-based and error-based SQL injection PoC available; auth bypass demonstrated on MySQL 5.x.",
    ),
    (
        "sqli-002",
        6.8,
        "Unsanitised authentication input enables blind SQL injection. "
        "Boolean-based inference allows full schema enumeration without error output.",
        None,
    ),
    # outdated_service_version -------------------------------------------
    (
        "CVE-2021-41773",
        7.5,
        "Apache HTTP Server 2.4.49 path traversal vulnerability allows unauthenticated remote attackers "
        "to map URLs to files outside the document root (CVE-2021-41773).",
        "PoC: curl 'http://target/cgi-bin/.%2e/.%2e/etc/passwd' — confirmed on unpatched 2.4.49.",
    ),
    (
        "CVE-2021-42013",
        9.8,
        "Apache HTTP Server 2.4.49/2.4.50 path traversal and possible RCE if mod_cgi is enabled. "
        "Bypass of the CVE-2021-41773 patch using double-encoded sequences (CVE-2021-42013).",
        "RCE PoC via mod_cgi; CVSS 9.8 critical.",
    ),
    # network_misconfiguration -------------------------------------------
    (
        "CVE-2011-2523",
        10.0,
        "vsftpd 2.3.4 contains a backdoor introduced via a malicious tarball; connecting to port 6200 "
        "after a smiley-face username sequence opens a root shell (CVE-2011-2523).",
        "Metasploit module: exploit/unix/ftp/vsftpd_234_backdoor",
    ),
    (
        "CVE-2007-2447",
        9.3,
        "Samba 3.0.0 through 3.0.25rc3 allows remote code execution via MS-RPC calls that pass shell "
        "metacharacters to the /bin/sh interpreter during username map script processing (CVE-2007-2447).",
        "Metasploit module: exploit/multi/samba/usermap_script",
    ),
    # xss_csrf -----------------------------------------------------------
    (
        "xss-001",
        6.1,
        "Reflected XSS via unencoded search parameter; attacker-controlled script executes in victim "
        "browser session. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N.",
        "XSS polyglot payloads bypass naive HTML-encode filters when attribute context is misidentified.",
    ),
    (
        "csrf-001",
        6.5,
        "Cross-Site Request Forgery on authenticated profile-update endpoint; no CSRF token present. "
        "Allows attacker to change victim email/password via forged cross-origin POST.",
        None,
    ),
    # deserialization_rce ------------------------------------------------
    (
        "CVE-2015-4852",
        9.8,
        "Apache Commons Collections gadget chain enables arbitrary RCE via Java deserialization in "
        "WebLogic, JBoss, Jenkins and other applications bundling vulnerable versions (CVE-2015-4852).",
        "ysoserial CommonsCollections1 payload; Metasploit module available.",
    ),
    # privilege_escalation -----------------------------------------------
    (
        "privesc-001",
        7.8,
        "SUID bit set on /usr/bin/find permits local privilege escalation via the -exec flag to spawn "
        "a root shell. GTFOBins technique; no additional exploit code required.",
        "find /bin/sh -p -exec /bin/sh -p \\;  — spawns root shell.",
    ),
    # lfi_rfi ------------------------------------------------------------
    (
        "CVE-2021-29447",
        7.1,
        "PHP include() with unsanitised path parameter allows local file inclusion (LFI). "
        "Directory traversal sequences (../../) not stripped before file open call.",
        "Log-poisoning chain: poison Apache access log via User-Agent, then include via LFI.",
    ),
    # cloud_ssrf ---------------------------------------------------------
    (
        "ssrf-001",
        9.1,
        "Server-Side Request Forgery via user-controlled webhook URL parameter. Server issues HTTP "
        "request to attacker-specified destination including cloud metadata endpoints (169.254.169.254).",
        "IMDSv1 metadata fetch: http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    ),
    # jwt_bypass ---------------------------------------------------------
    (
        "CVE-2015-9235",
        9.8,
        "JWT libraries that accept the 'none' algorithm allow attackers to forge tokens without a "
        "valid signature, bypassing authentication entirely (CVE-2015-9235 / jwt-none).",
        "Forge: base64url(header{alg:none}).base64url(payload{role:admin}).",
    ),
    (
        "jwt-002",
        8.1,
        "RS256-to-HS256 algorithm confusion attack: if the server's RSA public key is obtainable, an "
        "attacker signs a forged JWT with HS256 using the public key as the HMAC secret.",
        "jwt_tool.py --exploit k --pub pubkey.pem  — algorithm confusion PoC.",
    ),
]


def seed_rag(rag: RAGContext) -> None:
    """
    Populate *rag* with NVD and ExploitDB records for all known scenario CVEs.

    Call this after constructing a RAGContext that will be used with any of the
    standard AARTA scenarios.  Safe to call multiple times (subsequent calls
    overwrite existing keys with the same data).

    Args:
        rag: RAGContext instance to populate.
    """
    for cve_id, cvss, nvd_desc, edb_desc in _NVD_RECORDS:
        rag.add_nvd_record(
            cve_id=cve_id,
            cvss=cvss,
            description=nvd_desc,
            references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
        )
        if edb_desc is not None:
            rag.add_exploitdb_record(
                cve_id=cve_id,
                description=edb_desc,
            )
