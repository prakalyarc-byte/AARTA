"""
AARTA SQLMap Tool Wrapper
Invokes SQLMap with --level=3 --risk=1 --batch flags for safe, non-destructive
proof-of-concept SQL injection validation.
No data extraction is performed. Output is parsed for injection confirmation only.
"""
import subprocess
import tempfile
import os
import re
import json
import logging
from typing import Optional

from ..schemas import ExploitResult
from .. import config
from ..core.scope_validator import validate_scope
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)


def run_sqlmap(
    url: str,
    indicator_id: str,
    binary: str = None,
    level: int = None,
    risk: int = None,
    timeout: int = None,
    data: Optional[str] = None,
    forms: bool = True,
) -> ExploitResult:
    """
    Run SQLMap against a URL to validate SQL injection vulnerability.
    Strictly limited to PoC validation — no data dumping, no os-shell.

    Parameters
    ----------
    url : str
        Target URL with potential injection point.
    indicator_id : str
        The VulnIndicator this result maps to.
    binary : str
        Path to SQLMap binary (default from config: "sqlmap")
    level : int
        SQLMap level 1-5 (default from config: 3 = thorough)
    risk : int
        SQLMap risk 1-3 (default from config: 1 = safe)
    timeout : int
        Timeout in seconds (default from config: 600)
    data : str, optional
        POST data string.
    forms : bool
        Whether to test HTML forms (--forms flag).

    Returns
    -------
    ExploitResult
        Normalized result: success/failure + access level + notes.
    """
    # Try to use config if available
    if not config.ALLOW_REAL_TOOLS:
        raise PermissionError("Real tools are disabled. Set AARTA_ALLOW_REAL_TOOLS=1 for an authorized lab.")
    parsed_url = urlsplit(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname or parsed_url.username or parsed_url.password:
        raise ValueError("SQLMap target must be a credential-free HTTP(S) URL.")
    resolved_ip = validate_scope(url)
    # Pin the network destination to the validated address to prevent DNS rebinding.
    pinned_netloc = resolved_ip
    if parsed_url.port:
        pinned_netloc = f"{resolved_ip}:{parsed_url.port}"
    url = urlunsplit((parsed_url.scheme, pinned_netloc, parsed_url.path, parsed_url.query, parsed_url.fragment))
    if level is not None and not 1 <= int(level) <= 5:
        raise ValueError("SQLMap level must be between 1 and 5.")
    if risk is not None and not 1 <= int(risk) <= 3:
        raise ValueError("SQLMap risk must be between 1 and 3.")
    if binary is None or level is None or risk is None or timeout is None:
        try:
            from ..config import DEFAULT_CONFIG
            if binary is None:
                binary = DEFAULT_CONFIG.sqlmap.binary
            if level is None:
                level = DEFAULT_CONFIG.sqlmap.level
            if risk is None:
                risk = DEFAULT_CONFIG.sqlmap.risk
            if timeout is None:
                timeout = DEFAULT_CONFIG.sqlmap.timeout
        except ImportError:
            binary = binary or "sqlmap"
            level = level or 3
            risk = risk or 1
            timeout = timeout or 600
    
    with tempfile.TemporaryDirectory() as tmpdir:
        cmd = [
            binary,
            "-u", url,
            f"--level={level}",
            f"--risk={risk}",
            "--output-dir", tmpdir,
            "--technique=BEUST",    # all techniques
            "--no-cast",
            "--batch",
        ]

        if data:
            cmd.extend(["--data", data])

        if forms:
            cmd.append("--forms")

        # Explicitly forbid data extraction for safety
        # (no --dump, no --dump-all, no --os-shell, no --os-cmd)

        logger.info(f"[SQLMap] Running against {url}: {' '.join(cmd[:8])}...")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            output = result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            logger.error(f"[SQLMap] Timed out for {url}")
            return ExploitResult(
                indicator_id=indicator_id,
                success=False,
                notes="SQLMap timed out.",
            )
        except FileNotFoundError:
            logger.error(f"[SQLMap] Binary '{binary}' not found.")
            return ExploitResult(
                indicator_id=indicator_id,
                success=False,
                notes="SQLMap binary not found.",
            )

        return _parse_sqlmap_output(output, indicator_id, url)


def _parse_sqlmap_output(output: str, indicator_id: str, url: str) -> ExploitResult:
    """Parse SQLMap stdout/stderr for injection confirmation."""
    output_lower = output.lower()

    # Success indicators
    injectable_patterns = [
        r"parameter .+ is vulnerable",
        r"sqlmap identified the following injection point",
        r"is vulnerable\. do you want to exploit",
        r"\[INFO\] testing .+ injectable",
        r"injectable",
    ]

    for pattern in injectable_patterns:
        if re.search(pattern, output_lower):
            # Extract injection technique if possible
            tech_match = re.search(
                r"(boolean-based blind|time-based blind|error-based|union query|stacked queries)",
                output_lower
            )
            technique = tech_match.group(1) if tech_match else "sql-injection"

            # Extract DB info if present
            db_match = re.search(r"back-end dbms:\s*(.+)", output_lower)
            db_info = db_match.group(1).strip() if db_match else "unknown"

            logger.info(f"[SQLMap] SQL injection CONFIRMED for {url}: {technique}")
            return ExploitResult(
                indicator_id=indicator_id,
                success=True,
                technique=technique,
                access=f"SQL injection ({db_info})",
                notes=f"SQLMap confirmed injection. DBMS: {db_info}. "
                      "No data was extracted (PoC only).",
            )

    # Check for "not vulnerable" explicit statement
    if "not injectable" in output_lower or "no viable" in output_lower:
        logger.info(f"[SQLMap] No injection found for {url}")
        return ExploitResult(
            indicator_id=indicator_id,
            success=False,
            notes="SQLMap found no SQL injection vulnerabilities.",
        )

    # Ambiguous output
    logger.warning(f"[SQLMap] Ambiguous output for {url}")
    return ExploitResult(
        indicator_id=indicator_id,
        success=False,
        notes="SQLMap output was ambiguous; no injection confirmed.",
    )
