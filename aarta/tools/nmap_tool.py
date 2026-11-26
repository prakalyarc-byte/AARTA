"""
AARTA Nmap Tool Wrapper
Invokes Nmap as a Python subprocess, captures XML output, and normalizes it
into PortRecord and ServiceRecord Pydantic objects.
"""
import subprocess
import tempfile
import os
import xml.etree.ElementTree as ET
import logging
from typing import Optional

from ..schemas import PortRecord, ServiceRecord
from .. import config
from ..core.scope_validator import validate_scope

logger = logging.getLogger(__name__)


def run_nmap(
    target_ip: str,
    binary: str = None,
    timeout: int = None,
    extra_flags: Optional[list] = None,
) -> ServiceRecord:
    """
    Run Nmap against target_ip and return a normalized ServiceRecord.

    Parameters
    ----------
    target_ip : str
        Validated IP address within lab scope.
    binary : str
        Path to Nmap binary (default from config: "nmap")
    timeout : int
        Timeout in seconds (default from config: 300)
    extra_flags : list, optional
        Additional flags to append (e.g., from re-scan pass).

    Returns
    -------
    ServiceRecord
        Normalized scan result.
    """
    # Try to use config if available
    if not config.ALLOW_REAL_TOOLS:
        raise PermissionError("Real tools are disabled. Set AARTA_ALLOW_REAL_TOOLS=1 for an authorized lab.")
    target_ip = validate_scope(target_ip)
    if extra_flags and any(flag.lower().startswith(("-i", "--script", "--exclude", "-o")) for flag in extra_flags):
        raise ValueError("Extra Nmap input, script, exclusion, and output flags are not accepted.")
    if binary is None or timeout is None:
        try:
            from ..config import DEFAULT_CONFIG
            if binary is None:
                binary = DEFAULT_CONFIG.nmap.binary
            if timeout is None:
                timeout = DEFAULT_CONFIG.nmap.timeout
        except ImportError:
            binary = binary or "nmap"
            timeout = timeout or 300
    
    flags = ["-sV", "-sC", "-O", "--script=default"]
    
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_path = tmp.name

    try:
        cmd = [
            binary,
            *flags,
            "-oX", xml_path,
            target_ip,
        ]
        if extra_flags:
            cmd.extend(extra_flags)

        logger.info(f"[Nmap] Running: {' '.join(cmd)}")

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        if result.returncode not in [0, 1]:
            logger.warning(f"[Nmap] Non-zero exit ({result.returncode}): {result.stderr[:500]}")

        with open(xml_path, "r", encoding="utf-8", errors="replace") as f:
            xml_content = f.read()

        return _parse_nmap_xml(xml_content, target_ip)

    except subprocess.TimeoutExpired:
        logger.error(f"[Nmap] Timed out after {timeout}s for target {target_ip}")
        return ServiceRecord(hostname=target_ip, ip_address=target_ip)
    except FileNotFoundError:
        logger.error(f"[Nmap] Binary '{binary}' not found. Returning empty ServiceRecord.")
        return ServiceRecord(hostname=target_ip, ip_address=target_ip)
    finally:
        if os.path.exists(xml_path):
            os.unlink(xml_path)


def _parse_nmap_xml(xml_content: str, target_ip: str) -> ServiceRecord:
    """Parse Nmap XML output into a ServiceRecord."""
    ports: list[PortRecord] = []
    hostname = target_ip
    os_guess = None
    os_confidence = None

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        logger.error(f"[Nmap] XML parse error: {e}")
        return ServiceRecord(hostname=target_ip, ip_address=target_ip)

    for host in root.findall("host"):
        # Hostname
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                target_ip = addr.get("addr", target_ip)
        for hostnames_el in host.findall("hostnames"):
            for hn in hostnames_el.findall("hostname"):
                if hn.get("type") == "PTR":
                    hostname = hn.get("name", target_ip)

        # OS detection
        os_el = host.find("os")
        if os_el is not None:
            best_match = os_el.find("osmatch")
            if best_match is not None:
                os_guess = best_match.get("name")
                os_confidence = int(best_match.get("accuracy", 0))

        # Ports
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                portid = int(port_el.get("portid", 0))
                protocol = port_el.get("protocol", "tcp")
                state_el = port_el.find("state")
                state = state_el.get("state", "unknown") if state_el is not None else "unknown"

                service_el = port_el.find("service")
                service_name = None
                version = None
                extra_info = None

                if service_el is not None:
                    service_name = service_el.get("name")
                    product = service_el.get("product", "")
                    ver = service_el.get("version", "")
                    extra = service_el.get("extrainfo", "")
                    parts = [p for p in [product, ver] if p]
                    version = " ".join(parts) if parts else None
                    extra_info = extra if extra else None

                ports.append(PortRecord(
                    port=portid,
                    protocol=protocol,
                    state=state,
                    service=service_name,
                    version=version,
                    extra_info=extra_info,
                ))

    return ServiceRecord(
        hostname=hostname,
        ip_address=target_ip,
        os_guess=os_guess,
        os_confidence=os_confidence,
        ports=ports,
        raw_nmap_xml=xml_content[:8000],  # truncate for context object size
    )


def _parse_nmap_xml(xml_content: str, target_ip: str) -> ServiceRecord:
    """Parse Nmap XML output into a ServiceRecord."""
    ports: list[PortRecord] = []
    hostname = target_ip
    os_guess = None
    os_confidence = None

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        logger.error(f"[Nmap] XML parse error: {e}")
        return ServiceRecord(hostname=target_ip, ip_address=target_ip)

    for host in root.findall("host"):
        # Hostname
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                target_ip = addr.get("addr", target_ip)
        for hostnames_el in host.findall("hostnames"):
            for hn in hostnames_el.findall("hostname"):
                if hn.get("type") == "PTR":
                    hostname = hn.get("name", target_ip)

        # OS detection
        os_el = host.find("os")
        if os_el is not None:
            best_match = os_el.find("osmatch")
            if best_match is not None:
                os_guess = best_match.get("name")
                os_confidence = int(best_match.get("accuracy", 0))

        # Ports
        ports_el = host.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                portid = int(port_el.get("portid", 0))
                protocol = port_el.get("protocol", "tcp")
                state_el = port_el.find("state")
                state = state_el.get("state", "unknown") if state_el is not None else "unknown"

                service_el = port_el.find("service")
                service_name = None
                version = None
                extra_info = None

                if service_el is not None:
                    service_name = service_el.get("name")
                    product = service_el.get("product", "")
                    ver = service_el.get("version", "")
                    extra = service_el.get("extrainfo", "")
                    parts = [p for p in [product, ver] if p]
                    version = " ".join(parts) if parts else None
                    extra_info = extra if extra else None

                ports.append(PortRecord(
                    port=portid,
                    protocol=protocol,
                    state=state,
                    service=service_name,
                    version=version,
                    extra_info=extra_info,
                ))

    return ServiceRecord(
        hostname=hostname,
        ip_address=target_ip,
        os_guess=os_guess,
        os_confidence=os_confidence,
        ports=ports,
        raw_nmap_xml=xml_content[:8000],  # truncate for context object size
    )
