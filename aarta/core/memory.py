"""
ScanMemory: Persistent SQLite-based memory for prior scan results.
Enables temporal awareness and vulnerability delta detection.
"""

import sqlite3
import json
import hashlib
import uuid
from pathlib import Path
from typing import Optional, Dict, List
from datetime import datetime


class ScanMemory:
    """Manages persistent scan history using SQLite."""

    def __init__(self, db_path: Optional[str] = None, in_memory: bool = False):
        """
        Initialize ScanMemory.
        
        Args:
            db_path: Path to SQLite DB file. If None, uses ~/.aarta/scans.db
            in_memory: If True, uses in-memory DB (for testing)
        """
        if in_memory:
            self.db_path = f"file:aarta-{uuid.uuid4().hex}?mode=memory&cache=shared"
            self._use_uri = True
            self._keeper_connection = sqlite3.connect(self.db_path, uri=True)
        elif db_path:
            self.db_path = db_path
            self._use_uri = False
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        else:
            # Default: ~/.aarta/scans.db
            home = Path.home()
            aarta_dir = home / ".aarta"
            aarta_dir.mkdir(exist_ok=True)
            self.db_path = str(aarta_dir / "scans.db")
            self._use_uri = False

        self._init_db()

    def _init_db(self):
        """Initialize SQLite schema if needed."""
        conn = self._connect()
        cursor = conn.cursor()
        
        # Create scans table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_ip TEXT NOT NULL,
                scan_date TEXT NOT NULL,
                cve_list TEXT NOT NULL,
                cvss_scores TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Create index on target_ip for faster lookups
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_target_ip ON scans(target_ip)
        """)
        
        conn.commit()
        conn.close()

    def _connect(self):
        return sqlite3.connect(self.db_path, uri=self._use_uri)

    def write_scan(
        self,
        target_ip: str,
        scan_date: str,
        cve_list: List[str],
        cvss_scores: Dict[str, float]
    ) -> None:
        """
        Write scan result to memory.
        
        Args:
            target_ip: Target IP address or pseudo-IP (hash of scenario_id)
            scan_date: Date of scan (ISO format YYYY-MM-DD)
            cve_list: List of CVE IDs found
            cvss_scores: Dict mapping CVE ID -> CVSS score
        """
        conn = self._connect()
        cursor = conn.cursor()
        
        cve_json = json.dumps(cve_list)
        cvss_json = json.dumps(cvss_scores)
        
        cursor.execute(
            """
            INSERT INTO scans (target_ip, scan_date, cve_list, cvss_scores)
            VALUES (?, ?, ?, ?)
            """,
            (target_ip, scan_date, cve_json, cvss_json)
        )
        
        conn.commit()
        conn.close()

    def read_prior_scan(self, target_ip: str) -> Optional[Dict]:
        """
        Retrieve the most recent scan for a target.
        
        Args:
            target_ip: Target IP address or pseudo-IP
            
        Returns:
            Dict with keys: target_ip, scan_date, cve_list, cvss_scores, or None if no prior scan
        """
        conn = self._connect()
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT target_ip, scan_date, cve_list, cvss_scores
            FROM scans
            WHERE target_ip = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (target_ip,)
        )
        
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return None
        
        target_ip, scan_date, cve_json, cvss_json = row
        return {
            "target_ip": target_ip,
            "scan_date": scan_date,
            "cve_list": json.loads(cve_json),
            "cvss_scores": json.loads(cvss_json),
        }

    def compute_delta(
        self,
        target_ip: str,
        current_cves: List[str]
    ) -> Dict:
        """
        Compute vulnerability delta (new + removed) since last scan.
        
        Args:
            target_ip: Target IP address or pseudo-IP
            current_cves: List of CVE IDs in current scan
            
        Returns:
            Dict with keys:
                - new_cves: CVEs found this scan but not prior
                - removed_cves: CVEs in prior scan but not this one
                - prior_scan_date: Date of prior scan (or None)
                - prior_cve_count: Number of CVEs in prior scan (or 0)
        """
        prior = self.read_prior_scan(target_ip)
        
        if not prior:
            return {
                "new_cves": current_cves,
                "removed_cves": [],
                "prior_scan_date": None,
                "prior_cve_count": 0,
            }
        
        prior_cves = set(prior["cve_list"])
        current_cves_set = set(current_cves)
        
        new_cves = list(current_cves_set - prior_cves)
        removed_cves = list(prior_cves - current_cves_set)
        
        return {
            "new_cves": new_cves,
            "removed_cves": removed_cves,
            "prior_scan_date": prior["scan_date"],
            "prior_cve_count": len(prior_cves),
        }

    def hash_scenario_id(self, scenario_id: str) -> str:
        """
        Convert scenario ID to pseudo-IP for memory lookups.
        Used in basic version (mock tools) since scenarios don't have real target IPs.
        
        Args:
            scenario_id: Scenario identifier
            
        Returns:
            Pseudo-IP string (e.g., "192.168.0.1")
        """
        hash_obj = hashlib.sha256(scenario_id.encode("utf-8"))
        hash_hex = hash_obj.hexdigest()
        
        return f"scenario:{hash_hex}"

    def clear_all(self) -> None:
        """Clear all scan records (for testing)."""
        conn = self._connect()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans")
        conn.commit()
        conn.close()
