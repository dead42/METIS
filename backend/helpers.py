"""
Shared helper utilities for the Investigation Management System backend.
Extracted from main.py to reduce duplication.
"""

import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional


def serialize_datetime_fields(obj: dict, fields: tuple = None) -> dict:
    """Convert datetime objects in a dict to ISO format strings.
    
    If `fields` is given, only convert those keys.
    Otherwise, scan all values in the dict.
    """
    if fields:
        for key in fields:
            val = obj.get(key)
            if isinstance(val, datetime):
                obj[key] = val.isoformat()
    else:
        for key, val in obj.items():
            if isinstance(val, datetime):
                obj[key] = val.isoformat()
    return obj


def parse_datetime(value: Any) -> Optional[datetime]:
    """Parse a datetime string, handling ISO format with 'Z' suffix.
    
    Returns None if the value cannot be parsed.
    """
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        s = str(value).replace('Z', '+00:00')
        return datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def parse_iocs(inv: dict) -> dict:
    """Extract and normalise the IOC field from an investigation dict.
    
    Always returns a dict (never None or str).
    """
    iocs = inv.get('iocs') or {}
    if isinstance(iocs, str):
        try:
            iocs = json.loads(iocs)
        except (json.JSONDecodeError, ValueError):
            iocs = {}
    if not isinstance(iocs, dict):
        iocs = {}
    return iocs


def sanitize_filename(name: str) -> str:
    """Sanitize a filename for use in Content-Disposition headers.
    
    Strips directory components, replaces dangerous characters,
    and collapses multiple underscores.
    """
    import os
    name = os.path.basename(str(name))
    name = re.sub(r'[^\w.\-\s]', '_', name)
    name = re.sub(r'_+', '_', name).strip('_')
    return name or 'download'


def csv_safe(value: Any) -> str:
    """Prevent CSV injection by prefixing dangerous start characters with a quote.
    
    Cells starting with =, +, -, @, \\t, or \\r get a leading single-quote.
    """
    s = str(value) if value is not None else ''
    if s and s[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + s
    return s
