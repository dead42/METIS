"""Export and seed the packaged default detection-rule catalog."""

import gzip
import json
import logging
import os
from typing import Any, Dict, Iterable, Optional

from psycopg2 import extras

logger = logging.getLogger(__name__)

PACKAGED_RULES_PATH = os.path.join(os.path.dirname(__file__), 'default_security_rules.jsonl.gz')
JSONB_FIELDS = {
    'mitre_tactics', 'mitre_techniques', 'tags', 'data_sources', 'platforms', 'references'
}
RULE_FIELDS = (
    'name', 'rule_type', 'severity', 'status', 'rule_content', 'description',
    'mitre_tactics', 'mitre_techniques', 'tags', 'author', 'version', 'source',
    'false_positive_rate', 'data_sources', 'platforms', 'references',
    'imported_from', 'imported_at', 'created_at', 'updated_at',
)


def _json_value(value: Any) -> Any:
    if hasattr(value, 'isoformat'):
        return value.isoformat()
    raise TypeError(f'Unsupported value for rule seed JSON: {type(value).__name__}')


def export_rule_catalog(database, output_path: str = PACKAGED_RULES_PATH) -> int:
    """Write every current security rule to a compressed JSONL catalog.

    Database IDs and analyst foreign keys are intentionally excluded so the
    catalog can be loaded into a different installation without ID collisions.
    Rule author display names and all rule-definition metadata are preserved.
    """
    connection = database.get_connection()
    count = 0
    try:
        cursor = connection.cursor(cursor_factory=extras.RealDictCursor)
        columns = ', '.join(
            f'"{field}"' if field == 'references' else field
            for field in RULE_FIELDS
        )
        cursor.execute(f'SELECT {columns} FROM security_rules ORDER BY id')
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with gzip.open(output_path, 'wt', encoding='utf-8', newline='\n') as output:
            while True:
                rows = cursor.fetchmany(500)
                if not rows:
                    break
                for row in rows:
                    output.write(json.dumps(dict(row), default=_json_value, separators=(',', ':')))
                    output.write('\n')
                    count += 1
        cursor.close()
        logger.info('Exported %s security rules to %s', count, output_path)
        return count
    finally:
        database.return_connection(connection)


def seed_packaged_rules(cursor, seed_path: Optional[str] = None, batch_size: int = 500) -> int:
    """Seed all packaged rules only when the target catalog has no rules.

    Existing catalogs are left completely untouched. Rule IDs and author IDs
    are generated/resolved by the destination installation instead of copied.
    """
    cursor.execute('SELECT 1 FROM security_rules LIMIT 1')
    if cursor.fetchone():
        logger.info('Skipping packaged security-rule seed: target catalog is not empty')
        return 0

    path = seed_path or PACKAGED_RULES_PATH
    if not os.path.isfile(path):
        logger.info('No packaged security-rule catalog found at %s; skipping seed', path)
        return 0

    quoted_columns = ', '.join(
        '"references"' if field == 'references' else field
        for field in RULE_FIELDS
    )
    insert_sql = (
        f'INSERT INTO security_rules ({quoted_columns}) VALUES %s '
        'ON CONFLICT (name, rule_type) DO NOTHING'
    )

    inserted = 0
    batch = []
    with gzip.open(path, 'rt', encoding='utf-8') as seed_file:
        for line_number, line in enumerate(seed_file, start=1):
            if not line.strip():
                continue
            try:
                rule: Dict[str, Any] = json.loads(line)
                if not rule.get('name') or not rule.get('rule_type') or rule.get('rule_content') is None:
                    raise ValueError('missing required name, rule_type, or rule_content')
                values = []
                for field in RULE_FIELDS:
                    value = rule.get(field)
                    if field in JSONB_FIELDS:
                        value = extras.Json(value if value is not None else [])
                    values.append(value)
                batch.append(tuple(values))
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError(f'Invalid packaged security rule at line {line_number}: {exc}') from exc

            if len(batch) >= batch_size:
                extras.execute_values(cursor, insert_sql, batch, page_size=batch_size)
                inserted += len(batch)
                batch.clear()

    if batch:
        extras.execute_values(cursor, insert_sql, batch, page_size=batch_size)
        inserted += len(batch)

    logger.info('Seeded %s packaged security rules', inserted)
    return inserted