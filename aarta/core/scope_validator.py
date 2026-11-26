"""
AARTA Scope Validator
Mandatory safety gate: refuses to execute against IP ranges outside the declared lab subnet.
This runs before any agent is invoked.
"""
import ipaddress
import re
import socket
from typing import Union
from urllib.parse import urlsplit

from aarta.config import LabConfig, DEFAULT_CONFIG


class ScopeValidationError(Exception):
    """Raised when a target falls outside the permitted lab scope."""
    pass


def _resolve_to_ip(target: str) -> str:
    """Resolve a plain host, IP address, or HTTP(S) URL to an IP address."""
    if not isinstance(target, str) or not target.strip():
        raise ScopeValidationError("Target must be a non-empty hostname, IP, or HTTP(S) URL.")
    target = target.strip()
    if any(char in target for char in ("\\r", "\\n", "\\x00", "\\t")):
        raise ScopeValidationError("Target contains invalid control characters.")
    candidate = target if "://" in target else f"//{target}"
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeValidationError("Only HTTP(S) URLs are accepted as targets.")
        if parsed.username or parsed.password:
            raise ScopeValidationError("Target URLs must not contain credentials.")
        host = parsed.hostname
        # Accessing .port validates malformed/out-of-range port syntax.
        _ = parsed.port
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid target: {exc}") from exc
    if not host or any(char in host for char in (";", "|", "&", "`", "$", "<", ">")):
        raise ScopeValidationError("Target host is missing or contains unsafe characters.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror as e:
        raise ScopeValidationError(f"Cannot resolve target '{host}' to IP: {e}") from e


def validate_scope(target: str, config: LabConfig = None) -> str:
    """
    Validate that the target falls within permitted lab subnets.

    Parameters
    ----------
    target : str
        IP address, hostname, or URL.
    config : LabConfig
        Lab configuration with allowed subnets list.

    Returns
    -------
    str
        The resolved IP address (to be used downstream).

    Raises
    ------
    ScopeValidationError
        If the target is outside permitted scope.
    """
    if config is None:
        config = DEFAULT_CONFIG.lab if hasattr(DEFAULT_CONFIG, 'lab') else LabConfig()

    if not config.require_scope_validation:
        raise ScopeValidationError("Scope validation cannot be disabled for an assessment.")

    resolved_ip = _resolve_to_ip(target)

    try:
        ip_obj = ipaddress.ip_address(resolved_ip)
    except ValueError:
        raise ScopeValidationError(f"'{resolved_ip}' is not a valid IP address.")

    for subnet_str in config.allowed_subnets:
        try:
            network = ipaddress.ip_network(subnet_str, strict=False)
            if ip_obj in network:
                return resolved_ip
        except ValueError:
            continue

    allowed = ", ".join(config.allowed_subnets)
    raise ScopeValidationError(
        f"TARGET OUT OF SCOPE: '{target}' resolves to {resolved_ip}, "
        f"which is not within any permitted lab subnet: [{allowed}]. "
        f"AARTA only operates against explicitly authorized targets."
    )
