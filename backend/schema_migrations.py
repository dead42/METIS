"""Versioned schema migrations.

``DatabaseHandler.init_database`` still creates the baseline schema with
idempotent ``CREATE ... IF NOT EXISTS`` statements. That baseline is frozen at
``BASELINE_VERSION``. Every later schema change is a numbered SQL file in
``backend/migrations`` named ``NNNN_short_description.sql``; each file runs
exactly once, in order, and is recorded in the ``schema_migrations`` ledger.

Migrations run on the caller's cursor, so they share the startup advisory lock
and transaction: a failing migration rolls the whole startup change back.
"""

import logging
import re
from pathlib import Path
from typing import List, NamedTuple

logger = logging.getLogger(__name__)

BASELINE_VERSION = 6
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_FILENAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


class Migration(NamedTuple):
    version: int
    description: str
    path: Path


def discover_migrations(directory: Path = MIGRATIONS_DIR) -> List[Migration]:
    """Return migrations in version order; reject anything ambiguous."""
    if not directory.is_dir():
        return []
    found = {}
    for path in sorted(directory.glob("*.sql")):
        match = _FILENAME.match(path.name)
        if not match:
            raise ValueError(f"Migration file name must look like 0007_add_thing.sql: {path.name}")
        version = int(match.group(1))
        if version <= BASELINE_VERSION:
            raise ValueError(f"{path.name}: versions up to {BASELINE_VERSION} belong to the baseline schema")
        if version in found:
            raise ValueError(f"Duplicate migration version {version}: {found[version].path.name}, {path.name}")
        found[version] = Migration(version, match.group(2).replace("_", " "), path)
    return [found[version] for version in sorted(found)]


def latest_version(directory: Path = MIGRATIONS_DIR) -> int:
    migrations = discover_migrations(directory)
    return migrations[-1].version if migrations else BASELINE_VERSION


def apply_pending_migrations(cursor, directory: Path = MIGRATIONS_DIR) -> List[int]:
    """Apply migrations not yet in the ledger. Returns the versions applied."""
    migrations = discover_migrations(directory)
    if not migrations:
        return []
    cursor.execute("SELECT version FROM schema_migrations")
    recorded = {row[0] for row in cursor.fetchall()}
    applied = []
    for migration in migrations:
        if migration.version in recorded:
            continue
        logger.info("Applying schema migration %04d (%s)", migration.version, migration.description)
        cursor.execute(migration.path.read_text(encoding="utf-8"))
        cursor.execute(
            "INSERT INTO schema_migrations (version, description) VALUES (%s, %s)",
            (migration.version, migration.description),
        )
        applied.append(migration.version)
    return applied
