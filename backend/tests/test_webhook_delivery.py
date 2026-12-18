"""Isolated webhook outbox tests; no configured services or credentials used."""
import hashlib
import hmac
import http.server
import json
import os
import socket
import sys
import threading
import uuid
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import webhook_delivery as delivery


def _answer(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return (family, socket.SOCK_STREAM, 6, "", (ip, 80))


@pytest.mark.parametrize("url,answers", [
    ("http://example.test/", [_answer("127.0.0.1")]),
    ("https://example.test/", [_answer("8.8.8.8"), _answer("10.0.0.1")]),
    ("https://example.test/", [_answer("::ffff:127.0.0.1")]),
    ("https://example.test/", []),
    ("http://user:password@example.test/", [_answer("8.8.8.8")]),
    ("file://example.test/", [_answer("8.8.8.8")]),
    ("http://example.test/#fragment", [_answer("8.8.8.8")]),
    ("http://example.test/\r\nX-Injection: bad", [_answer("8.8.8.8")]),
])
def test_target_rejected(url, answers):
    with mock.patch.dict(os.environ, {"METIS_SSRF_DISABLED": ""}), \
         mock.patch.object(delivery, "_resolve", return_value=answers):
        with pytest.raises(delivery.TargetRejected):
            delivery._validate_target(url)


@pytest.mark.parametrize("flag", ["1", "true", "yes", "TRUE"])
def test_internal_target_opt_out_still_resolves_and_pins(flag):
    with mock.patch.dict(os.environ, {"METIS_SSRF_DISABLED": flag}), \
         mock.patch.object(delivery, "_resolve", side_effect=[
             [_answer("10.2.3.4")], [_answer("127.0.0.1")]
         ]) as resolver:
        assert delivery._validate_target("https://example.test/hook")[3] == "10.2.3.4"
        assert delivery._validate_target("https://example.test/hook")[3] == "127.0.0.1"
        assert resolver.call_count == 2
        with pytest.raises(delivery.TargetRejected):
            delivery._validate_target("http://user:pass@example.test/")


def test_opt_out_does_not_allow_invalid_or_multicast_targets():
    with mock.patch.dict(os.environ, {"METIS_SSRF_DISABLED": "1"}), \
         mock.patch.object(delivery, "_resolve", return_value=[_answer("224.0.0.1")]):
        with pytest.raises(delivery.TargetRejected):
            delivery._validate_target("http://example.test/")


def test_internal_opt_out_send_connects_to_pinned_ip():
    connection = mock.MagicMock()
    connection.getresponse.return_value.status = 204
    with mock.patch.dict(os.environ, {"METIS_SSRF_DISABLED": "yes"}), \
         mock.patch.object(delivery, "_resolve", return_value=[_answer("10.2.3.4")]), \
         mock.patch.object(delivery.http.client, "HTTPConnection", return_value=connection) as factory:
        assert delivery._send("http://internal.test:8080/hook", b"{}", "test", None, 1) == 204
    factory.assert_called_once_with("10.2.3.4", 8080, timeout=10)
    assert connection.request.call_args.kwargs["headers"]["Host"] == "internal.test:8080"


def test_dns_is_checked_each_attempt_and_pinned():
    with mock.patch.dict(os.environ, {"METIS_SSRF_DISABLED": ""}), \
         mock.patch.object(delivery, "_resolve", side_effect=[
        [_answer("8.8.8.8")], [_answer("127.0.0.1")]
    ]) as resolve:
        assert delivery._validate_target("https://example.test/a?b=1") == (
            "https", "example.test", 443, "8.8.8.8", "/a?b=1")
        with pytest.raises(delivery.TargetRejected):
            delivery._validate_target("https://example.test/a?b=1")
        assert resolve.call_count == 2


def test_actual_transmitted_bytes_are_signed_and_redirect_is_not_followed():
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((body, dict(self.headers)))
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/redirected")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    body = json.dumps({"event": "demo", "data": {"text": "é"}, "timestamp": "now"}).encode()
    try:
        # Only this test overrides the guard; its target is a disposable local server.
        with mock.patch.object(delivery, "_validate_target", return_value=(
            "http", "example.test", server.server_port, "127.0.0.1", "/hook"
        )):
            assert delivery._send("http://example.test/hook", body, "demo", "synthetic-secret", 41) == 302
    finally:
        server.shutdown()
        thread.join(timeout=3)
        server.server_close()
    assert len(received) == 1
    transmitted, headers = received[0]
    assert transmitted == body
    assert headers["X-Webhook-Signature"] == "sha256=" + hmac.new(
        b"synthetic-secret", transmitted, hashlib.sha256).hexdigest()
    assert headers["X-Webhook-Event"] == "demo"
    assert headers["X-Webhook-Delivery-ID"] == "41"
    assert headers["Host"] == f"example.test:{server.server_port}"


def _row(**overrides):
    return dict({"id": 8, "webhook_id": 1, "url": "https://example.test",
                 "secret": "encrypted-value", "is_test": False, "is_active": True,
                 "failure_count": 0, "body": '{"event":"a"}', "event_type": "a",
                 "attempt_count": 0}, **overrides)


def test_secret_failure_is_visible_and_never_sent_unsigned():
    service = delivery.WebhookDeliveryService(None, mock.Mock(side_effect=ValueError("private details")))
    with mock.patch.object(delivery, "_send") as send:
        assert service._deliver(_row()) == ("secret_unavailable", None)
        send.assert_not_called()
    service = delivery.WebhookDeliveryService(None, lambda _: None)
    with mock.patch.object(delivery, "_send") as send:
        assert service._deliver(_row()) == ("secret_unavailable", None)
        send.assert_not_called()


def test_status_classification_and_disabled_subscription():
    service = delivery.WebhookDeliveryService(None, lambda _: "plain")
    with mock.patch.object(delivery, "_send", return_value=503) as send:
        assert service._deliver(_row()) == ("http_error", 503)
        assert service._deliver(_row(is_active=False)) == ("unavailable", None)
        assert service._deliver(_row(failure_count=10)) == ("unavailable", None)
        assert service._deliver(_row(is_test=True, is_active=False)) == ("http_error", 503)
        assert send.call_count == 2
    with mock.patch.object(delivery, "_send", side_effect=delivery.TargetRejected()):
        assert service._deliver(_row()) == ("target_rejected", None)
    with mock.patch.object(delivery, "_send", side_effect=TimeoutError()):
        assert service._deliver(_row()) == ("transport_error", None)
    assert [delivery._backoff(n) for n in range(1, 6)] == [10, 20, 40, 80, 160]


class EnqueueCursor:
    def __init__(self, *, collision=False, count=1, ids=(7,)):
        self.collision, self.count, self.ids = collision, count, ids
        self.calls = []
        self.last = ""

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        self.last = sql

    def fetchone(self):
        if "SELECT d.id" in self.last:
            return (1,) if self.collision else None
        if "SELECT count" in self.last:
            return (self.count,)
        if "SELECT id FROM webhook_subscriptions" in self.last:
            return (1,)
        raise AssertionError(self.last)

    def fetchall(self):
        return [(i,) for i in self.ids]


def test_enqueue_is_caller_transaction_and_contains_no_secret():
    cur = EnqueueCursor()
    service = delivery.WebhookDeliveryService(None, lambda value: value)
    assert service.enqueue(cur, "status_changed", {"value": "synthetic"}, "event-1") == [7]
    insert = next(params for sql, params in cur.calls if "INSERT INTO webhook_deliveries" in sql)
    assert json.loads(insert[2])["data"] == {"value": "synthetic"}
    assert not any("secret" in sql for sql, _ in cur.calls)
    assert not any("COMMIT" in sql.upper() for sql, _ in cur.calls)
    assert cur.calls[0][0].startswith("SELECT pg_advisory_xact_lock")


def test_queue_capacity_and_key_collision_fail_loudly():
    service = delivery.WebhookDeliveryService(None, lambda value: value)
    with pytest.raises(delivery.QueueFullError):
        service.enqueue(EnqueueCursor(count=delivery.MAX_PENDING + 1), "x", {}, "event-1")
    cur = EnqueueCursor(collision=True)
    with pytest.raises(ValueError, match="different content"):
        service.enqueue(cur, "x", {}, "event-1")
    assert not any("INSERT INTO" in sql for sql, _ in cur.calls)
    with pytest.raises(ValueError, match="too large"):
        service.enqueue(EnqueueCursor(), "x", {"x": "a" * 70000}, "event-2")


def test_test_delivery_targets_subscription_and_is_marked_test():
    cur = EnqueueCursor()
    service = delivery.WebhookDeliveryService(None, lambda value: value)
    assert service.enqueue_test(cur, 12, "test-unique", {"message": "test"}) == [7]
    insert = next(params for sql, params in cur.calls if "INSERT INTO webhook_deliveries" in sql)
    assert insert[1] == "webhook_test"
    assert insert[3:7] == (True, 12, 12, 12)


def test_claim_commit_failure_never_sends():
    class Cursor:
        rowcount = 1
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def execute(self, sql, params=None): self.sql = sql
        def fetchone(self):
            return {"locked": True} if "pg_try_advisory_lock" in self.sql else _row()
        def fetchall(self): return []

    class Connection:
        def __init__(self): self.commits = 0
        def cursor(self, **kwargs): return Cursor()
        def commit(self):
            self.commits += 1
            if self.commits == 2:
                raise RuntimeError("claim commit failed")
        def rollback(self): pass

    conn = Connection()
    db = mock.Mock()
    db.get_connection.return_value = conn
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    with mock.patch.object(service, "_deliver") as send:
        with pytest.raises(RuntimeError, match="claim commit failed"):
            service.run_once()
        send.assert_not_called()
    db.return_connection.assert_called_once_with(conn)


@pytest.fixture
def disposable_db():
    """Only opt in with a DSN for a database dedicated to disposable tests."""
    dsn = os.environ.get("WEBHOOK_TEST_DISPOSABLE_DSN")
    if not dsn:
        pytest.skip("WEBHOOK_TEST_DISPOSABLE_DSN not set")
    import psycopg2
    from psycopg2 import sql
    schema = "webhook_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

    class DB:
        def get_connection(self):
            conn = psycopg2.connect(dsn)
            with conn.cursor() as cur:
                cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            conn.commit()
            return conn
        def return_connection(self, conn):
            conn.close()

    db = DB()
    try:
        conn = db.get_connection()
        with conn.cursor() as cur:
            cur.execute("""CREATE TABLE webhook_subscriptions (
                id SERIAL PRIMARY KEY, url TEXT, secret TEXT, events TEXT[],
                is_active BOOLEAN DEFAULT TRUE, failure_count INTEGER DEFAULT 0,
                last_triggered_at TIMESTAMP, last_failure_at TIMESTAMP,
                last_failure_kind TEXT, last_failure_status INTEGER, updated_at TIMESTAMP)""")
            cur.execute((Path(__file__).resolve().parents[1] /
                         "migrations/0022_webhook_delivery.sql").read_text(encoding="utf-8"))
            cur.execute("""INSERT INTO webhook_subscriptions (url, secret, events)
                           VALUES ('https://example.test/hook', 'stored-ciphertext', ARRAY['event'])""")
        conn.commit()
        conn.close()
        yield db
    finally:
        with admin.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        admin.close()


def _enqueue_commit(db, service, key="key-1"):
    conn = db.get_connection()
    try:
        with conn.cursor() as cur:
            ids = service.enqueue(cur, "event", {"synthetic": True}, key)
        conn.commit()
        return ids
    finally:
        conn.close()


def test_postgres_transaction_retry_history_and_dedup(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    conn = db.get_connection()
    with conn.cursor() as cur:
        assert service.enqueue(cur, "event", {}, "rolled-back")
    conn.rollback()
    conn.close()
    assert service.history(1) == []
    assert len(_enqueue_commit(db, service)) == 1
    assert _enqueue_commit(db, service) == []
    conn = db.get_connection()
    with conn.cursor() as cur:
        with pytest.raises(ValueError, match="different content"):
            service.enqueue(cur, "event", {"synthetic": False}, "key-1")
    conn.rollback()
    conn.close()
    with mock.patch.object(delivery, "_send", side_effect=[503, 204]):
        assert service.run_once()
        history = service.history(1)
        assert history[0]["state"] == "pending"
        assert service.attempts(1, history[0]["id"])[0]["outcome"] == "http_error"
        assert not service.run_once()
        conn = db.get_connection()
        with conn.cursor() as cur:
            cur.execute("UPDATE webhook_deliveries SET next_attempt_at=CURRENT_TIMESTAMP")
        conn.commit()
        conn.close()
        assert service.run_once()
    history = service.history(1)
    assert history[0]["state"] == "succeeded"
    assert [a["outcome"] for a in service.attempts(1, history[0]["id"])] == ["http_error", "succeeded"]
    conn = db.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT failure_count, last_failure_status, last_triggered_at FROM webhook_subscriptions")
        count, status, last = cur.fetchone()
    conn.close()
    assert count == 0 and status == 503 and last is not None


def test_postgres_crash_recovery_records_unknown(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    _enqueue_commit(db, service)
    with mock.patch.object(service, "_deliver", side_effect=KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            service.run_once()
    assert service.history(1)[0]["state"] == "sending"
    assert not service.run_once()
    history = service.history(1)[0]
    assert history["state"] == "pending"
    assert service.attempts(1, history["id"])[0]["outcome"] == "unknown"


def test_postgres_retries_are_bounded_and_terminal_history_pruned(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    _enqueue_commit(db, service)
    with mock.patch.object(delivery, "_send", return_value=503) as send:
        for _ in range(delivery.MAX_ATTEMPTS):
            assert service.run_once()
            conn = db.get_connection()
            with conn.cursor() as cur:
                cur.execute("UPDATE webhook_deliveries SET next_attempt_at=CURRENT_TIMESTAMP")
            conn.commit()
            conn.close()
        assert not service.run_once()
    assert send.call_count == delivery.MAX_ATTEMPTS
    row = service.history(1)[0]
    assert row["state"] == "failed"
    assert len(service.attempts(1, row["id"])) == delivery.MAX_ATTEMPTS
    conn = db.get_connection()
    with conn.cursor() as cur:
        cur.execute("UPDATE webhook_deliveries SET finished_at=CURRENT_TIMESTAMP - interval '31 days'")
    conn.commit()
    conn.close()
    assert service.prune() == 1
    assert service.history(1) == []
    assert service.attempts(1, row["id"]) == []


def test_postgres_only_one_worker_sends_at_a_time(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    _enqueue_commit(db, service, "one")
    _enqueue_commit(db, service, "two")
    started, release = threading.Event(), threading.Event()
    outcomes = []
    def send(*args):
        started.set()
        assert release.wait(5)
        return 200
    def worker():
        try:
            outcomes.append(service.run_once())
        except BaseException as exc:
            outcomes.append(exc)
    with mock.patch.object(delivery, "_send", side_effect=send):
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            assert started.wait(5)
            assert not service.run_once()
        finally:
            release.set()
            thread.join(timeout=5)
    assert outcomes == [True]
    assert sorted(row["state"] for row in service.history(1)) == ["pending", "succeeded"]


def test_postgres_queue_limit_rolls_back_with_event(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    conn = db.get_connection()
    with mock.patch.object(delivery, "MAX_PENDING", 0):
        with conn.cursor() as cur:
            with pytest.raises(delivery.QueueFullError):
                service.enqueue(cur, "event", {}, "over-limit")
        conn.rollback()
    conn.close()
    assert service.history(1) == []


def test_postgres_deleted_subscription_keeps_visible_failure(disposable_db):
    db = disposable_db
    service = delivery.WebhookDeliveryService(db, lambda _: "secret")
    _enqueue_commit(db, service)
    conn = db.get_connection()
    with conn.cursor() as cur:
        cur.execute("DELETE FROM webhook_subscriptions WHERE id=1")
    conn.commit()
    conn.close()
    assert service.run_once()
    row = service.history(1)[0]
    assert row["webhook_id"] == 1 and row["state"] == "failed"
    assert service.attempts(1, row["id"])[0]["outcome"] == "unavailable"
