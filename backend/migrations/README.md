# Schema migrations

The baseline schema (version 6) is created by `DatabaseHandler.init_database`
with idempotent `CREATE ... IF NOT EXISTS` statements. Do not add new schema
changes there. Add a numbered SQL file here instead.

## Add a migration

1. Create `NNNN_short_description.sql`, using the next unused number after the
   highest file here (`0007_ai_job_runs.sql` is the first). Use lowercase letters,
   digits, and underscores.
2. Write plain PostgreSQL. The file runs once, inside the startup transaction
   and under the initialization advisory lock, so do not add `BEGIN`/`COMMIT`
   and do not use statements that cannot run in a transaction, such as
   `CREATE INDEX CONCURRENTLY`.
3. If the migration adds a table, review `TABLE_DEPENDENCY_ORDER` and
   `FK_REMAP_CONFIG` in `db_management.py` so backup and import include it.
4. Never edit or renumber a file that has shipped. Fix mistakes with a new one.

On startup each unapplied file runs in order and is recorded in the
`schema_migrations` table. If one fails, the transaction rolls back and the
backend refuses to start, leaving the database as it was. The export schema
version follows the highest migration number automatically.

## Test an upgrade before deploying

Back up first (**Admin Settings → Database**, or `pg_dump`), restore the backup
into a disposable PostgreSQL container, and start the new backend image against
that copy. Deploy only after it starts cleanly and
`SELECT version FROM schema_migrations ORDER BY version` shows the new version.