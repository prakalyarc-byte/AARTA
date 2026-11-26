"""AARTA Helper Functions - Utility functions for scan management and data processing"""

import uuid
from datetime import datetime


def new_scan_id() -> str:
    """Generate a new unique scan ID
    
    Returns:
        str: Unique scan identifier (scan-{timestamp}-{uuid})
    """
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    unique_id = str(uuid.uuid4())[:8]
    return f"scan-{timestamp}-{unique_id}"


def format_timestamp(dt: datetime) -> str:
    """Format datetime to readable string
    
    Args:
        dt: datetime object
        
    Returns:
        str: Formatted timestamp (HH:MM:SS)
    """
    if dt is None:
        return "N/A"
    return dt.strftime("%H:%M:%S")


def calculate_duration(start_time: datetime, end_time: datetime) -> float:
    """Calculate duration between two timestamps
    
    Args:
        start_time: Start datetime
        end_time: End datetime
        
    Returns:
        float: Duration in seconds
    """
    if start_time is None or end_time is None:
        return 0.0
    return (end_time - start_time).total_seconds()
