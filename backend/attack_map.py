"""Validation for the attack map document stored on an investigation.

The map is drawn in the browser and saved as one JSON document. This module
checks its shape and size before it is stored, so a malformed or oversized
request cannot be written to the case.
"""

import json
import math
import re
from datetime import datetime
from typing import Any, Dict, List

MAX_REQUEST_BYTES = 2_000_000
MAX_DOCUMENT_BYTES = 1_000_000
MAX_NODES = 500
MAX_CONNECTIONS = 2000
MAX_ZONES = 100
MAX_ID = 100
MAX_LABEL = 200
MAX_DESCRIPTION = 4000
MAX_TAGS = 30
MAX_TAG = 60


class AttackMapError(ValueError):
    """The submitted attack map is not acceptable; the message is safe to show."""


def _number(value: Any, what: str) -> float:
    try:
        valid = not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
    except OverflowError:
        valid = False
    if not valid:
        raise AttackMapError(f"{what} must be a number.")
    return value


def _text(value: Any, limit: int, what: str) -> str:
    if value is None:
        return ''
    if not isinstance(value, str):
        raise AttackMapError(f"{what} must be text.")
    if len(value) > limit:
        raise AttackMapError(f"{what} is longer than {limit} characters.")
    return value


def _identifier(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_ID:
        raise AttackMapError(f"{what} is missing a valid id.")
    return value


def _items(payload: Dict[str, Any], key: str, limit: int, plural: str) -> List[Dict[str, Any]]:
    items = payload.get(key)
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise AttackMapError(f"The attack map {plural} are not in the expected format.")
    if len(items) > limit:
        raise AttackMapError(f"An attack map can hold at most {limit} {plural}.")
    return items


def parse_revision(value: Any) -> int:
    """The saved revision of a stored map, or 0 when it has none."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def clean_attack_map(payload: Any) -> Dict[str, Any]:
    """Return the storable form of a submitted attack map, or raise AttackMapError."""
    if not isinstance(payload, dict):
        raise AttackMapError("The attack map is not in the expected format.")

    nodes = []
    node_ids = set()
    for raw in _items(payload, 'nodes', MAX_NODES, 'devices'):
        node = dict(raw)
        node['id'] = _identifier(raw.get('id'), "A device")
        if node['id'] in node_ids:
            raise AttackMapError("Two devices on the attack map share the same id.")
        node_ids.add(node['id'])
        node['label'] = _text(raw.get('label'), MAX_LABEL, "A device label")
        name = node['label'] or 'A device'
        node['type'] = _text(raw.get('type'), 40, f"The type of {name}") or 'server'
        node['x'] = _number(raw.get('x'), f"The position of {name}")
        node['y'] = _number(raw.get('y'), f"The position of {name}")
        node['description'] = _text(raw.get('description'), MAX_DESCRIPTION, f"The description of {name}")
        if 'indicator_value' in raw:
            _text(raw['indicator_value'], 253, f"The indicator on {name}")
        if 'indicator_kind' in raw:
            _text(raw['indicator_kind'], 40, f"The indicator type on {name}")
        if 'source_refs' in raw:
            refs = raw['source_refs']
            if not isinstance(refs, list) or len(refs) > 40:
                raise AttackMapError(f"The source references on {name} are not valid.")
            for ref in refs:
                _text(ref, 200, f"A source reference on {name}")
        tags = raw.get('tags') or []
        if not isinstance(tags, list) or len(tags) > MAX_TAGS:
            raise AttackMapError(f"{name} can have at most {MAX_TAGS} tags.")
        node['tags'] = [_text(tag, MAX_TAG, f"A tag on {name}") for tag in tags]
        if 'ipam' in raw and not isinstance(raw['ipam'], dict):
            raise AttackMapError(f"The IPAM link on {name} is not valid.")
        nodes.append(node)

    connections = []
    connection_ids = set()
    for raw in _items(payload, 'connections', MAX_CONNECTIONS, 'connections'):
        connection = dict(raw)
        connection['id'] = _identifier(raw.get('id'), "A connection")
        if connection['id'] in connection_ids:
            raise AttackMapError("Two connections on the attack map share the same id.")
        connection_ids.add(connection['id'])
        if (not isinstance(raw.get('from'), str) or not isinstance(raw.get('to'), str)
                or raw['from'] not in node_ids or raw['to'] not in node_ids):
            raise AttackMapError("A connection references a device that is not on the map.")
        connection['label'] = _text(raw.get('label'), MAX_LABEL, "A connection label")
        connection['color'] = _text(raw.get('color'), 20, "A connection color") or 'blue'
        if 'evidence_status' in raw and raw['evidence_status'] not in ('observed', 'analyst_assessed', 'unverified'):
            raise AttackMapError("A connection's evidence status is not valid.")
        if raw.get('step') is not None and (isinstance(raw['step'], bool) or not isinstance(raw['step'], int) or not 1 <= raw['step'] <= 99999):
            raise AttackMapError("A connection step must be a positive whole number.")
        if 'timestamp' in raw:
            timestamp = _text(raw['timestamp'], 40, "A connection timestamp")
            if timestamp:
                try:
                    parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    if parsed.utcoffset() is None:
                        raise ValueError
                except ValueError:
                    raise AttackMapError("A connection timestamp must be ISO 8601 with a timezone.")
        if 'technique' in raw:
            technique = _text(raw['technique'], 20, "A connection technique")
            if technique and not re.fullmatch(r'T\d{4}(?:\.\d{3})?', technique):
                raise AttackMapError("A connection technique must be a valid ATT&CK ID.")
        if 'evidence' in raw:
            _text(raw['evidence'], 1000, "A connection evidence reference")
        for field in ('source', 'time_range'):
            if field in raw:
                _text(raw[field], MAX_LABEL, f"A connection {field.replace('_', ' ')}")
        comment_id = raw.get('evidence_comment_id')
        if comment_id is not None and (isinstance(comment_id, bool) or not isinstance(comment_id, int) or comment_id <= 0):
            raise AttackMapError("A connection finding reference is not valid.")
        connections.append(connection)

    zones = []
    zone_ids = set()
    for raw in _items(payload, 'zones', MAX_ZONES, 'zones'):
        zone = dict(raw)
        zone['id'] = _identifier(raw.get('id'), "A zone")
        if zone['id'] in zone_ids:
            raise AttackMapError("Two zones on the attack map share the same id.")
        zone_ids.add(zone['id'])
        zone['label'] = _text(raw.get('label'), MAX_LABEL, "A zone label")
        for field in ('x', 'y', 'w', 'h'):
            zone[field] = _number(raw.get(field), "A zone's position and size")
        if zone['w'] <= 0 or zone['h'] <= 0:
            raise AttackMapError("A zone must have a width and height above zero.")
        zones.append(zone)

    document: Dict[str, Any] = {'nodes': nodes, 'connections': connections, 'zones': zones}

    view = payload.get('view')
    if isinstance(view, dict):
        try:
            cleaned_view = {field: _number(view.get(field), "view") for field in ('x', 'y', 'w', 'h')}
        except AttackMapError:
            cleaned_view = None
        if cleaned_view and cleaned_view['w'] > 0 and cleaned_view['h'] > 0:
            document['view'] = cleaned_view

    try:
        size = len(json.dumps(document, allow_nan=False))
    except (TypeError, ValueError):
        raise AttackMapError("The attack map contains values that cannot be stored.")
    if size > MAX_DOCUMENT_BYTES:
        raise AttackMapError("The attack map is too large to save. Remove some devices or shorten the notes.")
    return document
