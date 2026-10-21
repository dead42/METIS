from __future__ import annotations

from typing import Dict, Any


SCAN_LEVEL_DEFINITIONS = {
    'quick': {
        'label': 'Quick',
        'description': 'Fast triage for urgent but low-risk situations.',
        'max_enrich': 40,
        'batch_size': 5,
    },
    'balanced': {
        'label': 'Balanced',
        'description': 'Default routine scan for everyday investigations.',
        'max_enrich': 100,
        'batch_size': 10,
    },
    'deep': {
        'label': 'Deep',
        'description': 'Comprehensive scan for major incidents or high-value targets.',
        'max_enrich': 250,
        'batch_size': 15,
    },
}


def resolve_scan_level_config(scan_level: str | None, default_max_enrich: int = 100) -> Dict[str, Any]:
    """Resolve the scan depth configuration for discovery scans."""
    normalized = (scan_level or 'balanced').strip().lower()
    config = SCAN_LEVEL_DEFINITIONS.get(normalized, SCAN_LEVEL_DEFINITIONS['balanced'])

    max_enrich = int(default_max_enrich) if default_max_enrich is not None else config['max_enrich']
    if max_enrich <= 0:
        max_enrich = config['max_enrich']

    return {
        **config,
        'key': normalized if normalized in SCAN_LEVEL_DEFINITIONS else 'balanced',
        'max_enrich': min(max_enrich, 500),
    }
