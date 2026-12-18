# Saved-source count preview

`POST /api/admin/data-sources/{source_id}/preview`

Requires an authenticated admin and the normal CSRF header/cookie pair.
Body: `{"query":"192.0.2.1"}` or `{"query":"keyword phrase"}`.
Only one string is accepted: 1–200 characters, trimmed, without control
characters. Extra fields, draft configuration, credentials, SQL, target names,
and caller-selected limits are rejected.

The source must exist and be enabled in the saved database record. The preview
uses only saved credentials/settings and the current trusted-target policy. It
does not use a possibly stale registry adapter, substitute resolved IP addresses
for hostnames, weaken saved TLS settings, follow redirects, or inherit HTTP proxy
environment settings. Saved TLS settings are honored unchanged.

## Result and search scope

- `200 {"status":"ok","count":42}`: exact count in the bounded search scope.
- `200 {"status":"limited","count":1000}`: capped/lower-bound count, not an exact
  total. A connector's early termination can produce a smaller lower bound.
- Elasticsearch: literal phrase query against the saved `index_pattern`
  (default `*`), `size: 0`, a 1,001-hit counting/termination budget, a two-second
  server search timeout, and three-second synchronous HTTP phase timeouts.
  The response is streamed with a 64 KiB cap; compressed responses are rejected.
  Timed-out or partial-shard responses are errors, never successful empty counts.
- PostgreSQL: only the **first** saved `search_tables` entry and at most ten of
  its saved `ip_columns` or `text_columns`. IP input uses equality; keyword input
  uses a literal case-insensitive substring. Identifiers are validated/quoted;
  values are parameters. One `SELECT COUNT` over a subquery limited to 1,001
  matches is executed. Connection timeout is three seconds; startup options
  enforce read-only defaults, a two-second statement timeout, a 500ms lock
  timeout, and a three-second idle-transaction timeout. A read-only transaction
  is explicitly set, then rolled back and closed. No commit is issued.

Only count/status is returned, never raw records. No saved health, audit, source
configuration, or other application data is written.

## Worker ownership and limits — not cancellation of OS work

Preview has its **own two-worker pool per backend process**, separate from trust
evaluation. The entire saved-source lookup, policy reads/DNS, credential
decryption, synchronous adapter operation, and client/connection cleanup run in
one slot. There are no nested preview executors or async connector DNS tasks.
Work is rejected rather than queued when both slots are occupied.

The HTTP caller waits at most eight seconds for that worker result. This is
**not** a guarantee that DNS, database-driver I/O, or cleanup has finished.
Client cancellation and HTTP timeout **do not release the slot**. Only actual
worker completion releases it. A stuck resolver or cleanup can occupy a slot
indefinitely; if both slots stick, previews remain busy until those operations
finish or the process is otherwise recovered. No unbounded replacement workers
are created. Both preview and trust evaluation use fixed, bounded **daemon**
worker threads, not `ThreadPoolExecutor` (whose interpreter-exit hook joins even
daemonized executor threads). The pools do not register an exit-time join.
Trust evaluation has its own two-worker capacity and three-second caller wait.

Python cannot forcibly cancel these threads while the process is running.
At interpreter/process exit, daemon work is abandoned abruptly rather than
holding shutdown open: `finally` blocks, rollback, client/connection close, and
completion callbacks are **not guaranteed to run**. OS process teardown releases
its resources; this is not a promise of graceful remote-query cancellation.
PostgreSQL read-only/server timeout controls remain in effect. These workers
must remain restricted to read-only operations, never required persistent writes
or audit records. Explicit test-only `shutdown(wait=True)` still waits for
completion and must not be used by application shutdown on possibly stuck work;
`shutdown(wait=False)` (the default) stops accepting work without waiting or
cancelling it.

The metadata database's threaded pool must be available; preview refuses the
handler's shared-connection fallback instead of accessing it from worker threads.
These limits are per process, not a distributed/global concurrency quota.

Errors contain `detail`, not a fabricated count:

| HTTP | Meaning |
|---|---|
| 403 | Admin/CSRF authorization rejected |
| 404 | Saved source missing |
| 409 | Saved source disabled |
| 422 | Invalid input, saved search/auth settings, unavailable secret, or denied target |
| 502 | Connector operation/response failed |
| 503 | Preview busy, metadata pool/lookup unavailable, or trusted policy unavailable |
| 504 | Worker wait or connector query timeout; work/cleanup may still be completing |

Unauthenticated requests are subject to the existing authentication middleware.

## AI opt-in

New API creates and the database create helper default to `search` and
`contextual_suggestions`, not `ai_tools`. AI requires explicit capabilities.
Updates that omit capabilities preserve the saved list. Existing records,
schema defaults, and legacy migration seeds are not rewritten.

## Synthetic verification

Run `unittest` with PostgreSQL connection/pool construction patched **before**
test imports, as in the coordinating session's isolated runner. Include
`backend.tests.test_data_source_preview` alongside
`backend.tests.test_data_source_hardening` and the adjacent discovery/topology
unit suites. This avoids pytest's database-initialization fixture. Tests use
synthetic DB/client mocks and exercise timeout/cancellation at lookup, policy,
DNS, decryption, query, and cleanup, including actual adapter rollback ownership.
Isolated subprocess cases leave both workers genuinely blocked forever in
synthetic DNS or PostgreSQL rollback, verify timeout/cancellation retain every
slot without replacements, then require normal interpreter exit (no forced exit
or release of the stuck work). Database/network calls are blocked or mocked.
No live connector/database verification is authorized or implied.
