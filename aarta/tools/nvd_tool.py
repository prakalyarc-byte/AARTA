"""
AARTA NVD API + Exploit-DB Lookup Tool
Fetches CVSS v3.1 scores from the National Vulnerability Database API
and checks Exploit-DB for public PoC availability.
No exploits are executed — this is a metadata lookup only.
"""
import functools
import time
import logging
import re
import os
from typing import Optional
from urllib.parse import quote

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

logger = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EXPLOIT_DB_SEARCH = "https://www.exploit-db.com/search?cve={cve}"

# Rate limit: NVD allows ~5 req/sec without API key, 50/sec with key
_LAST_NVD_CALL: float = 0.0
NVD_RATE_LIMIT_DELAY = 0.6  # seconds


@functools.lru_cache(maxsize=512)
def lookup_cve(cve_id: str) -> dict:
    """
    Fetch CVSSv3.1 base score and metadata from NVD for a given CVE ID.

    Parameters
    ----------
    cve_id : str
        CVE identifier, e.g. "CVE-2021-44228"

    Returns
    -------
    dict with keys:
        cvss_v31_score, cvss_v31_vector, description, references, published, modified
    """
    if not REQUESTS_AVAILABLE:
        logger.warning("[NVD] 'requests' library not installed. Skipping NVD lookup.")
        return {}

    if not re.match(r'^CVE-\d{4}-\d+$', cve_id, re.IGNORECASE):
        logger.warning(f"[NVD] Invalid CVE ID format: {cve_id}")
        return {}

    global _LAST_NVD_CALL
    elapsed = time.time() - _LAST_NVD_CALL
    if elapsed < NVD_RATE_LIMIT_DELAY:
        time.sleep(NVD_RATE_LIMIT_DELAY - elapsed)

    # Try to get API key from config first, then environment
    api_key = None
    try:
        from ..config import DEFAULT_CONFIG
        api_key = DEFAULT_CONFIG.nvd.api_key
    except ImportError:
        pass
    
    if not api_key:
        api_key = os.getenv("NVD_API_KEY")
    
    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    url = f"{NVD_API_BASE}?cveId={quote(cve_id.upper())}"

    try:
        _LAST_NVD_CALL = time.time()
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        logger.error(f"[NVD] Request failed for {cve_id}: {e}")
        return {}

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        logger.info(f"[NVD] No data found for {cve_id}")
        return {}

    cve_data = vulnerabilities[0].get("cve", {})

    # Extract CVSSv3.1
    cvss_score = None
    cvss_vector = None
    metrics = cve_data.get("metrics", {})
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if key in metrics and metrics[key]:
            m = metrics[key][0].get("cvssData", {})
            cvss_score = m.get("baseScore")
            cvss_vector = m.get("vectorString")
            break

    # Description (English)
    desc_list = cve_data.get("descriptions", [])
    description = next(
        (d["value"] for d in desc_list if d.get("lang") == "en"),
        "No description available."
    )

    # References
    refs = [r.get("url", "") for r in cve_data.get("references", [])[:5]]

    result = {
        "cve_id": cve_id.upper(),
        "cvss_v31_score": cvss_score,
        "cvss_v31_vector": cvss_vector,
        "description": description,
        "references": refs,
        "published": cve_data.get("published"),
        "modified": cve_data.get("lastModified"),
    }

    logger.info(f"[NVD] {cve_id}: CVSS={cvss_score}, Vector={cvss_vector}")
    return result


def check_exploit_db(cve_id: str) -> dict:
    """
    Check Exploit-DB for a public PoC for the given CVE.
    Returns metadata only — does NOT download or execute any exploit.

    Parameters
    ----------
    cve_id : str
        CVE identifier.

    Returns
    -------
    dict with keys: has_poc, poc_url, exploit_db_id
    """
    if not REQUESTS_AVAILABLE:
        return {"has_poc": False, "poc_url": None, "exploit_db_id": None}

    if not re.match(r'^CVE-\d{4}-\d+$', cve_id, re.IGNORECASE):
        return {"has_poc": False, "poc_url": None, "exploit_db_id": None}

    # Use Exploit-DB search URL
    poc_url = EXPLOIT_DB_SEARCH.format(cve=cve_id.upper())
    
    try:
        headers = {
            "User-Agent": "AARTA-Research-Tool/1.0",
        }
        resp = requests.head(poc_url, headers=headers, timeout=10, allow_redirects=True)
        if resp.status_code == 200:
            logger.info(f"[ExploitDB] PoC search available for {cve_id}: {poc_url}")
            return {"has_poc": True, "poc_url": poc_url, "exploit_db_id": None}
    except Exception as e:
        logger.debug(f"[ExploitDB] Request failed for {cve_id}: {e}")

    return {"has_poc": False, "poc_url": None, "exploit_db_id": None}
