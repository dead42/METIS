"""Durable webhook outbox. Callers own authorization and event transactions.

See the integration contract on WebhookDeliveryService. No background task is
started here. All database exceptions propagate, including ambiguous commits.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import queue
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import datetime
from urllib.parse import urlsplit

from psycopg2.extras import RealDictCursor

MAX_ATTEMPTS = 5
MAX_PENDING = 10000
MAX_BODY_BYTES = 65536
RETENTION_DAYS = 30
_QUEUE_LOCK = (1296389185, 1464352849)
_WORKER_LOCK = (1296389185, 1464352855)


class QueueFullError(RuntimeError):
    pass


class TargetRejected(ValueError):
    pass


class WebhookEnqueueError(RuntimeError):
    """A required transactional outbox write failed."""


def enqueue_event(cursor, event_type, payload, event_key):
    """Enqueue inside the mutation transaction; fail without exposing payloads."""
    try:
        return WebhookDeliveryService._enqueue(cursor, event_type, payload, event_key)
    except Exception as exc:
        raise WebhookEnqueueError("Could not enqueue webhook event") from exc


_dns_requests = queue.Queue(maxsize=1)
_dns_start_lock = threading.Lock()
_dns_thread = None


def _dns_loop():
    while True:
        host, port, result = _dns_requests.get()
        try:
            result.put((socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), None))
        except Exception as exc:
            result.put((None, exc))
        finally:
            _dns_requests.task_done()


def _resolve(host, port):
    # A single daemon resolver bounds both blocked DNS calls and waiting work.
    # If system DNS hangs, subsequent attempts fail closed instead of spawning
    # unbounded threads. Service recovery requires DNS to recover or restart.
    global _dns_thread
    with _dns_start_lock:
        if _dns_thread is None:
            _dns_thread = threading.Thread(target=_dns_loop, daemon=True, name="webhook-dns")
            _dns_thread.start()
    result = queue.Queue(maxsize=1)
    try:
        _dns_requests.put_nowait((host, port, result))
        answers, error = result.get(timeout=5)
    except (queue.Full, queue.Empty):
        raise TargetRejected("Outbound target rejected") from None
    if error:
        raise TargetRejected("Outbound target rejected") from None
    return answers


def _validate_target(url):
    """Resolve once and pin; private targets require the explicit SSRF opt-out."""
    try:
        if not isinstance(url, str) or len(url) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in url):
            raise ValueError()
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError()
        host = parsed.hostname.encode("idna").decode("ascii")
        if "%" in host:
            raise ValueError()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError()
        answers = _resolve(host, port)
        if not answers:
            raise ValueError()
        allow_internal = os.getenv("METIS_SSRF_DISABLED", "").lower() in ("1", "true", "yes")
        ips = []
        for answer in answers:
            ip = ipaddress.ip_address(answer[4][0])
            mapped = getattr(ip, "ipv4_mapped", None)
            effective = mapped or ip
            if (effective.is_multicast or effective.is_unspecified or
                    (not allow_internal and (not ip.is_global or not effective.is_global))):
                raise ValueError()
            ips.append(str(ip))
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        path.encode("ascii")  # URLs must already be percent-encoded.
        return parsed.scheme, host, port, ips[0], path
    except (ValueError, UnicodeError, OSError):
        raise TargetRejected("Outbound target rejected") from None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _send(url, body, event_type, secret, delivery_id):
    scheme, host, port, ip, path = _validate_target(url)
    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Event": event_type,
        "X-Webhook-Delivery-ID": str(delivery_id),
    }
    if secret:
        headers["X-Webhook-Signature"] = "sha256=" + hmac.new(
            secret.encode("utf-8"), body, hashlib.sha256
        ).hexdigest()
    if scheme == "https":
        conn = _PinnedHTTPSConnection(host, port, ip, timeout=10)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=10)
        # When connecting to the pinned IP, preserve the original Host.
        display_host = "[" + host + "]" if ":" in host else host
        headers["Host"] = display_host if port == 80 else f"{display_host}:{port}"
    def abort():
        if conn.sock:
            try:
                conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    watchdog = threading.Timer(25, abort)
    watchdog.daemon = True
    watchdog.start()
    try:
        conn.request("POST", path, body=body, headers=headers)
        return conn.getresponse().status  # Never read or persist an untrusted body.
    finally:
        watchdog.cancel()
        conn.close()


def _backoff(attempt):
    return min(10 * (2 ** (attempt - 1)), 160)


class WebhookDeliveryService:
    """Use DBHandler's get_connection/return_connection and injected secret resolver.

    enqueue(cursor, event_type, payload, event_key) joins the caller's transaction.
    enqueue_test(cursor, webhook_id, event_key, payload) queues one admin test.
    No enqueue is durable until the caller commits; on error it must roll back.
    event_key is a stable, globally unique logical event identifier (max 200
    characters), reused on retries. IDs returned are newly inserted rows only.
    run_once() does one bounded attempt, globally serialized across processes;
    schedule it repeatedly on a dedicated thread, not on the asyncio event loop.
    history() and attempts() return metadata only, never URLs, bodies or secrets.
    All history/test API routes must independently require_admin and CSRF.
    """

    def __init__(self, db, resolve_secret):
        if not callable(resolve_secret):
            raise TypeError("resolve_secret must be callable")
        self.db = db
        self.resolve_secret = resolve_secret

    @contextmanager
    def _connection(self):
        conn = self.db.get_connection()
        try:
            yield conn
        except BaseException:
            conn.rollback()
            raise
        finally:
            self.db.return_connection(conn)

    @staticmethod
    def _enqueue(cursor, event_type, payload, event_key, webhook_id=None):
        if not isinstance(event_type, str) or not event_type or len(event_type) > 100:
            raise ValueError("Invalid event type")
        if not isinstance(event_key, str) or not event_key.strip() or len(event_key) > 200:
            raise ValueError("Invalid event key")
        if not isinstance(payload, dict):
            raise ValueError("Payload must be an object")
        body = json.dumps({"event": event_type, "data": payload,
                           "timestamp": datetime.now().isoformat()}, default=str, allow_nan=False)
        if len(body.encode("utf-8")) > MAX_BODY_BYTES:
            raise ValueError("Webhook payload too large")
        cursor.execute("SELECT pg_advisory_xact_lock(%s, %s)", _QUEUE_LOCK)
        if webhook_id is not None:
            cursor.execute("SELECT id FROM webhook_subscriptions WHERE id=%s", (webhook_id,))
            if not cursor.fetchone():
                raise LookupError("Webhook not found")
        # A reused key with different content must never silently discard an event.
        cursor.execute("""
            SELECT d.id FROM webhook_deliveries d JOIN webhook_subscriptions w ON w.id=d.subscription_id
            WHERE d.event_key=%s AND
                  ((%s::integer IS NOT NULL AND w.id=%s) OR
                   (%s::integer IS NULL AND w.is_active=TRUE AND COALESCE(w.failure_count,0)<10
                    AND %s=ANY(w.events)))
              AND (d.event_type<>%s OR d.body::jsonb->'data' <> %s::jsonb->'data')
            LIMIT 1
        """, (event_key, webhook_id, webhook_id, webhook_id, event_type, event_type, body))
        if cursor.fetchone():
            raise ValueError("Webhook event key already used for different content")
        cursor.execute("""
            INSERT INTO webhook_deliveries (webhook_id, subscription_id, event_key, event_type, body, is_test)
            SELECT id, id, %s, %s, %s, %s FROM webhook_subscriptions
            WHERE ((%s::integer IS NOT NULL AND id=%s) OR
                   (%s::integer IS NULL AND is_active=TRUE AND COALESCE(failure_count,0)<10
                    AND %s=ANY(events)))
            ON CONFLICT (subscription_id, event_key) DO NOTHING RETURNING id
        """, (event_key, event_type, body, webhook_id is not None,
              webhook_id, webhook_id, webhook_id, event_type))
        rows = cursor.fetchall()
        ids = [row["id"] if isinstance(row, dict) else row[0] for row in rows]
        cursor.execute("SELECT count(*) FROM webhook_deliveries WHERE state IN ('pending','sending')")
        count = cursor.fetchone()
        count = count["count"] if isinstance(count, dict) else count[0]
        if count > MAX_PENDING:
            raise QueueFullError("Webhook delivery queue is full; roll back the transaction")
        return ids

    def enqueue(self, cursor, event_type, payload, event_key):
        return self._enqueue(cursor, event_type, payload, event_key)

    def enqueue_test(self, cursor, webhook_id, event_key, payload):
        if not isinstance(webhook_id, int) or isinstance(webhook_id, bool) or webhook_id <= 0:
            raise ValueError("Invalid webhook id")
        return self._enqueue(cursor, "webhook_test", payload, event_key, webhook_id)

    @staticmethod
    def _recover(cur):
        # A previous lock holder died or lost its DB session after claiming.
        # Whether the remote received the POST is unknowable.
        cur.execute("""
            UPDATE webhook_deliveries
            SET state=CASE WHEN attempt_count >= %s THEN 'failed' ELSE 'pending' END,
                finished_at=CASE WHEN attempt_count >= %s THEN CURRENT_TIMESTAMP ELSE NULL END,
                next_attempt_at=CURRENT_TIMESTAMP + interval '160 seconds'
            WHERE state='sending' RETURNING id, attempt_count
        """, (MAX_ATTEMPTS, MAX_ATTEMPTS))
        for row in cur.fetchall():
            cur.execute("""
                UPDATE webhook_delivery_attempts SET outcome='unknown', finished_at=CURRENT_TIMESTAMP
                WHERE delivery_id=%s AND attempt_number=%s AND outcome='sending'
            """, (row["id"], row["attempt_count"]))
            if cur.rowcount != 1:
                raise RuntimeError("Missing webhook attempt during recovery")

    def run_once(self):
        """Return False if idle/another worker holds the lock, otherwise True.

        A crash after POST but before commit is recorded as unknown on recovery;
        retries are at-least-once. Recipients should deduplicate by delivery ID.
        """
        with self._connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s, %s) AS locked", _WORKER_LOCK)
                locked = cur.fetchone()["locked"]
                conn.commit()
                if not locked:
                    return False
                try:
                    self._recover(cur)
                    cur.execute("""
                        SELECT d.id, d.event_type, d.body, d.is_test, d.attempt_count,
                               w.id AS webhook_id, w.url, w.secret, w.is_active, w.failure_count
                        FROM webhook_deliveries d LEFT JOIN webhook_subscriptions w ON w.id=d.webhook_id
                        WHERE d.state='pending' AND d.next_attempt_at<=CURRENT_TIMESTAMP
                        ORDER BY d.next_attempt_at, d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
                    """)
                    row = cur.fetchone()
                    if row is None:
                        conn.commit()
                        return False
                    number = row["attempt_count"] + 1
                    cur.execute("UPDATE webhook_deliveries SET state='sending', attempt_count=%s WHERE id=%s",
                                (number, row["id"]))
                    cur.execute("INSERT INTO webhook_delivery_attempts (delivery_id, attempt_number) VALUES (%s,%s)",
                                (row["id"], number))
                    conn.commit()  # Must be durable before any network operation.

                    outcome, status = self._deliver(row)
                    retry = outcome == "transport_error" or (outcome == "http_error" and
                            (status in (408, 429) or status >= 500))
                    state = "succeeded" if outcome == "succeeded" else (
                        "pending" if retry and number < MAX_ATTEMPTS else "failed")
                    cur.execute("""
                        UPDATE webhook_delivery_attempts SET outcome=%s, status_code=%s,
                            finished_at=CURRENT_TIMESTAMP
                        WHERE delivery_id=%s AND attempt_number=%s AND outcome='sending'
                    """, (outcome, status, row["id"], number))
                    if cur.rowcount != 1:
                        raise RuntimeError("Webhook attempt was not recorded")
                    cur.execute("""
                        UPDATE webhook_deliveries SET state=%s,
                          finished_at=CASE WHEN %s='pending' THEN NULL ELSE CURRENT_TIMESTAMP END,
                          next_attempt_at=CURRENT_TIMESTAMP + (%s * interval '1 second')
                        WHERE id=%s AND state='sending'
                    """, (state, state, _backoff(number), row["id"]))
                    if cur.rowcount != 1:
                        raise RuntimeError("Webhook delivery was not recorded")
                    if row["webhook_id"] and not row["is_test"]:
                        if outcome == "succeeded":
                            cur.execute("""UPDATE webhook_subscriptions SET failure_count=0,
                                last_triggered_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=%s""",
                                        (row["webhook_id"],))
                        else:
                            kind = outcome if outcome in ("http_error", "transport_error", "secret_unavailable",
                                                          "target_rejected") else "delivery_failed"
                            cur.execute("""UPDATE webhook_subscriptions SET failure_count=COALESCE(failure_count,0)+1,
                                last_failure_at=CURRENT_TIMESTAMP, last_failure_kind=%s, last_failure_status=%s,
                                updated_at=CURRENT_TIMESTAMP WHERE id=%s""", (kind, status, row["webhook_id"]))
                    conn.commit()
                    return True
                finally:
                    # A rollback also clears any failed transaction before unlock.
                    conn.rollback()
                    cur.execute("SELECT pg_advisory_unlock(%s, %s)", _WORKER_LOCK)
                    conn.commit()

    def _deliver(self, row):
        if not row["webhook_id"] or (not row["is_test"] and
                                     (not row["is_active"] or (row["failure_count"] or 0) >= 10)):
            return "unavailable", None
        try:
            secret = self.resolve_secret(row["secret"])
            if row["secret"] and (not isinstance(secret, str) or not secret):
                return "secret_unavailable", None
        except Exception:
            return "secret_unavailable", None
        try:
            status = _send(row["url"], row["body"].encode("utf-8"), row["event_type"], secret, row["id"])
        except TargetRejected:
            return "target_rejected", None
        except Exception:
            return "transport_error", None
        return ("succeeded" if 200 <= status < 300 else "http_error"), status

    def history(self, webhook_id, limit=50, before_id=None):
        if not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        with self._connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""SELECT id, subscription_id AS webhook_id, event_key, event_type, is_test, state,
                    attempt_count, next_attempt_at, created_at, finished_at FROM webhook_deliveries
                    WHERE subscription_id=%s AND (%s::bigint IS NULL OR id<%s)
                    ORDER BY id DESC LIMIT %s""", (webhook_id, before_id, before_id, limit))
                rows = [dict(row) for row in cur.fetchall()]
            conn.commit()
            return rows

    def attempts(self, webhook_id, delivery_id):
        with self._connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""SELECT a.attempt_number, a.started_at, a.finished_at, a.outcome, a.status_code
                    FROM webhook_delivery_attempts a JOIN webhook_deliveries d ON d.id=a.delivery_id
                    WHERE d.subscription_id=%s AND d.id=%s ORDER BY a.attempt_number""", (webhook_id, delivery_id))
                rows = [dict(row) for row in cur.fetchall()]
            conn.commit()
            return rows

    def prune(self):
        """Delete terminal history older than 30 days, at most 1000 per call."""
        with self._connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""DELETE FROM webhook_deliveries WHERE id IN
                    (SELECT id FROM webhook_deliveries WHERE state IN ('succeeded','failed')
                     AND finished_at < CURRENT_TIMESTAMP - interval '30 days'
                     ORDER BY finished_at LIMIT 1000)""")
                count = cur.rowcount
            conn.commit()
            return count
