"""Formatting helpers for attack-map report renderers."""

from typing import Any, Dict, Iterable, List, Mapping


_EVIDENCE_STATUSES = {'observed', 'analyst_assessed', 'unverified'}


def node_detail(node: Mapping[str, Any]) -> str:
    ipam = node.get('ipam')
    return _display_value(
        (ipam.get('network') if isinstance(ipam, dict) else None)
        or node.get('indicator_value') or node.get('ip')
    )


def _display_value(value: Any) -> str:
    if value is None:
        return ''
    if isinstance(value, (list, tuple)):
        return '; '.join(filter(None, (_display_value(item) for item in value)))
    if isinstance(value, dict):
        start = value.get('start') or value.get('from')
        end = value.get('end') or value.get('to')
        if start is not None or end is not None:
            return ' – '.join(part for part in (_display_value(start), _display_value(end)) if part)
        return '; '.join(f'{key}: {_display_value(item)}' for key, item in value.items() if item is not None)
    return str(value)


def connection_report_rows(
    nodes: Iterable[Mapping[str, Any]],
    connections: Iterable[Mapping[str, Any]],
) -> List[Dict[str, str]]:
    """Return display-ready connection records; missing status is never implied as observed."""
    node_labels = {
        node.get('id'): _display_value(node.get('label') or node.get('name') or node.get('type') or node.get('id') or '?')
        for node in nodes
    }
    rows = []
    for connection in connections:
        provenance = connection.get('provenance')
        provenance = provenance if isinstance(provenance, dict) else {}
        status = connection.get('evidence_status')
        if not isinstance(status, str) or status not in _EVIDENCE_STATUSES:
            status = 'unverified'
        step = connection.get('step')
        if isinstance(step, bool) or not isinstance(step, int) or step < 1:
            step = ''
        rows.append({
            'from': node_labels.get(connection.get('from'), '?'),
            'to': node_labels.get(connection.get('to'), '?'),
            'direction': '<->' if connection.get('bidirectional') is True else '->',
            'label': _display_value(connection.get('label')),
            'evidence_status': status,
            'step': str(step) if step else '',
            'timestamp': _display_value(connection.get('timestamp')),
            'technique': _display_value(connection.get('technique')),
            'evidence': '; '.join(filter(None, (
                f"Finding #{connection['evidence_comment_id']}" if connection.get('evidence_comment_id') else '',
                _display_value(connection.get('evidence')),
            ))),
            'source': _display_value(connection.get('source') or provenance.get('source')),
            'time_range': _display_value(connection.get('time_range') or provenance.get('time_range')),
        })
    return rows
