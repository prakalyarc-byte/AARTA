"""
AARTA Nikto Tool Wrapper
Invokes Nikto as a Python subprocess with JSON output, and normalizes findings
into VulnIndicator Pydantic objects with preliminary severity and confidence scores.
"""
import subprocess
import tempfile
import os
import json
import re
import logging
from typing import Optional

from ..schemas import VulnIndicator
from .. import config
from ..core.scope_validator import validate_scope

logger = logging.getLogger(__name__)

# CVE pattern for extracting from Nikto descriptions
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)


def run_nikto(
    target: str,
    port: int = 80,
    ssl: bool = False,
    binary: str = None,
    timeout: int = None,
) -> list:
    """
    Run Nikto against the target HTTP service and return VulnIndicator list.

    Parameters
    ----------
    target : str
        IP address or hostname.
    port : int
        HTTP/HTTPS port (default 80).
    ssl : bool
        Use SSL/TLS (default False; set True for port 443).
    binary : str
        Path to Nikto binary (default from config: "nikto")
    timeout : int
        Timeout in seconds (default from config: 300)

    Returns
    -------
    list[VulnIndicator]
        Normalized vulnerability indicators from Nikto.
    """
    # Try to use config if available
    if not config.ALLOW_REAL_TOOLS:
        raise PermissionError("Real tools are disabled. Set AARTA_ALLOW_REAL_TOOLS=1 for an authorized lab.")
    target = validate_scope(target)
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    if binary is None or timeout is None:
        try:
            from ..config import DEFAULT_CONFIG
            if binary is None:
                binary = DEFAULT_CONFIG.nikto.binary
            if timeout is None:
                timeout = DEFAULT_CONFIG.nikto.timeout
        except ImportError:
            binary = binary or "nikto"
            timeout = timeout or 300
    
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        json_path = tmp.name

    try:
        url = f"{'https' if ssl else 'http'}://{target}:{port}"
        cmd = [
            binary,
            "-h", url,
            "-o", json_path,
            "-Format", "json",
        ]
        if ssl:
            cmd.extend(["-ssl"])

        logger.info(f"[Nikto] Running: {' '.join(cmd)}")

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        if not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
            logger.warning(f"[Nikto] No output produced for {url}")
            return []

        with open(json_path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read().strip()

        return _parse_nikto_json(raw, target, port)

    except subprocess.TimeoutExpired:
        logger.error(f"[Nikto] Timed out after {timeout}s for {target}:{port}")
        return []
    except FileNotFoundError:
        logger.error(f"[Nikto] Binary '{binary}' not found.")
        return []
    finally:
        if os.path.exists(json_path):
            os.unlink(json_path)


def _parse_nikto_json(raw: str, target: str, port: int) -> list:
    """Parse Nikto JSON output into VulnIndicator objects."""
    indicators: list = []

    try:
        # Nikto sometimes outputs a wrapper object or array; handle both
        data = json.loads(raw)
    except json.JSONDecodeError:
        # Try to extract the JSON array/object
        match = re.search(r'\[.*\]', raw, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group())
            except json.JSONDecodeError:
                logger.error("[Nikto] Could not parse JSON output.")
                return []
        else:
            logger.error("[Nikto] No valid JSON found in Nikto output.")
            return []

    # Nikto JSON structure: {"host": ..., "vulnerabilities": [...]}
    vulns = []
    if isinstance(data, dict):
        vulns = data.get("vulnerabilities", [])
    elif isinstance(data, list):
        # Some versions produce a list of scan results
        for item in data:
            if isinstance(item, dict):
                vulns.extend(item.get("vulnerabilities", []))

    for i, vuln in enumerate(vulns):
        desc = vuln.get("msg", vuln.get("description", "No description"))
        url = vuln.get("url", vuln.get("uri", None))
        nikto_id = vuln.get("id", vuln.get("OSVDB", f"NIKTO-{i+1:04d}"))

        # Extract CVE/CWE from description
        cve_matches = CVE_PATTERN.findall(desc)
        cwe_matches = CWE_PATTERN.findall(desc)

        cve_id = cve_matches[0].upper() if cve_matches else None
        cwe_id = cwe_matches[0].upper() if cwe_matches else None

        # Heuristic confidence and severity from Nikto item attributes
        confidence = _estimate_confidence(vuln, desc)
        severity = _estimate_severity(vuln, desc, cve_id)

        indicator = VulnIndicator(
            id=f"NIKTO-{i+1:04d}",
            source="nikto",
            cve_id=cve_id,
            cwe_id=cwe_id,
            description=desc,
            affected_port=port,
            affected_url=url,
            raw_evidence=json.dumps(vuln)[:500],
            confidence=confidence,
            preliminary_severity=severity,
        )
        indicators.append(indicator)

    logger.info(f"[Nikto] Found {len(indicators)} vulnerability indicators for {target}:{port}")
    return indicators


def _estimate_confidence(vuln: dict, desc: str) -> float:
    """Heuristic confidence score based on Nikto finding attributes."""
    desc_lower = desc.lower()
    if any(kw in desc_lower for kw in ["confirmed", "vulnerable", "exploitable"]):
        return 0.85
    if any(kw in desc_lower for kw in ["detected", "found", "enabled"]):
        return 0.70
    if any(kw in desc_lower for kw in ["possible", "may", "might"]):
        return 0.45
    return 0.55


def _estimate_severity(vuln: dict, desc: str, cve_id: Optional[str]) -> str:
    """Heuristic severity estimation from description keywords."""
    desc_lower = desc.lower()
    if any(kw in desc_lower for kw in ["remote code execution", "rce", "command injection", "sql injection"]):
        return "critical"
    if any(kw in desc_lower for kw in ["xss", "cross-site", "csrf", "ssrf", "directory traversal", "lfi", "rfi"]):
        return "high"
    if any(kw in desc_lower for kw in ["information disclosure", "header", "cookie", "misconfiguration"]):
        return "medium"
    if any(kw in desc_lower for kw in ["outdated", "version", "banner"]):
        return "low"
    return "unknown"
