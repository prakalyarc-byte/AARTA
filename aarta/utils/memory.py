"""AARTA Scan Memory System - Persistent storage of scan history"""

import json
import sqlite3
from pathlib import Path
from datetime import datetime
from typing import List, Optional, Dict, Any


class ScanMemory:
    """Manages scan history using SQLite database"""
    
    def __init__(self, db_path: Optional[str] = None):
        """Initialize scan memory
        
        Args:
            db_path: Path to SQLite database (default: ~/.aarta/scans.db)
        """
        if db_path is None:
            home = Path.home()
            aarta_dir = home / ".aarta"
            aarta_dir.mkdir(exist_ok=True)
            db_path = str(aarta_dir / "scans.db")
        
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """Initialize database schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                start_time TEXT,
                end_time TEXT,
                phase TEXT,
                variant TEXT,
                vulnerabilities_count INTEGER DEFAULT 0,
                execution_path TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                vuln_id TEXT,
                description TEXT,
                source TEXT,
                cve_id TEXT,
                confidence REAL,
                FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def save_scan(self, scan_id: str, target: str, metadata: Dict[str, Any]):
        """Save scan to database
        
        Args:
            scan_id: Unique scan identifier
            target: Target IP/hostname
            metadata: Scan metadata dictionary
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO scans 
            (scan_id, target, start_time, end_time, phase, variant, execution_path)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            target,
            metadata.get("start_time"),
            metadata.get("end_time"),
            metadata.get("phase"),
            metadata.get("variant"),
            json.dumps(metadata.get("execution_path", []))
        ))
        
        conn.commit()
        conn.close()
    
    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve scan from database
        
        Args:
            scan_id: Scan identifier
            
        Returns:
            Dictionary with scan data or None
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row is None:
            return None
        
        return {
            "scan_id": row[0],
            "target": row[1],
            "start_time": row[2],
            "end_time": row[3],
            "phase": row[4],
            "variant": row[5],
            "vulnerabilities_count": row[6],
            "execution_path": json.loads(row[7]) if row[7] else []
        }
    
    def get_recent_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get recent scans
        
        Args:
            limit: Maximum number of scans to return
            
        Returns:
            List of scan records
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (limit,))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [
            {
                "scan_id": row[0],
                "target": row[1],
                "phase": row[4],
                "variant": row[5],
                "vulnerabilities_count": row[6]
            }
            for row in rows
        ]
    
    def save_vulnerability(self, scan_id: str, vuln_data: Dict[str, Any]):
        """Save vulnerability to database
        
        Args:
            scan_id: Associated scan ID
            vuln_data: Vulnerability dictionary
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO vulnerabilities
            (id, scan_id, vuln_id, description, source, cve_id, confidence)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            vuln_data.get("id", f"{scan_id}-{vuln_data.get('cve_id', 'unknown')}"),
            scan_id,
            vuln_data.get("vuln_id"),
            vuln_data.get("description"),
            vuln_data.get("source"),
            vuln_data.get("cve_id"),
            vuln_data.get("confidence", 0.0)
        ))
        
        conn.commit()
        conn.close()
    
    def get_scan_vulnerabilities(self, scan_id: str) -> List[Dict[str, Any]]:
        """Get vulnerabilities for a scan
        
        Args:
            scan_id: Scan identifier
            
        Returns:
            List of vulnerability records
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM vulnerabilities WHERE scan_id = ?
        """, (scan_id,))
        
        rows = cursor.fetchall()
        conn.close()
        
        return [
            {
                "id": row[0],
                "vuln_id": row[2],
                "description": row[3],
                "source": row[4],
                "cve_id": row[5],
                "confidence": row[6]
            }
            for row in rows
        ]
