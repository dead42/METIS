from types import SimpleNamespace
from unittest import mock
from datetime import datetime, timedelta, timezone
import hashlib
import asyncio

from fastapi.testclient import TestClient
import pytest

import auth
import main


def test_rule_repository_sync_requires_admin_before_reading_credentials():
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    user = SimpleNamespace(is_admin=False)
    with mock.patch.object(main.Session, "get_session", return_value=user):
        with mock.patch.object(main, "get_current_user", return_value=None):
            assert client.post("/api/rule-repositories/123/sync").status_code == 401

        with mock.patch.object(main, "get_current_user", return_value=user), \
                mock.patch.object(main.db, "get_rule_repository_internal") as get_repo:
            assert client.post("/api/rule-repositories/123/sync").status_code == 403
            get_repo.assert_not_called()

        user.is_admin = True
        with mock.patch.object(main, "get_current_user", return_value=user), \
                mock.patch.object(main.db, "get_rule_repository_internal", return_value=None) as get_repo:
            assert client.post("/api/rule-repositories/123/sync").status_code == 404
            get_repo.assert_called_once_with(123)


def test_system_info_uses_active_session_count():
    user = SimpleNamespace(email="admin@example.invalid")
    client = TestClient(main.app, cookies={"session_token": "test"})
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user), \
            mock.patch.object(main.db, "get_analyst_by_email", return_value={"is_admin": True}), \
            mock.patch.object(main.Session, "get_active_session_count", return_value=7):
        response = client.get("/api/admin/system-info")
    assert response.status_code == 200
    assert response.json()["active_sessions"] == 7


def test_active_session_count_uses_database_and_surfaces_errors():
    db = mock.Mock()
    db.get_active_session_count.return_value = 4
    with mock.patch.object(auth, "SESSION_BACKEND", "database"), \
            mock.patch.object(auth, "_get_db", return_value=db):
        assert auth.Session.get_active_session_count() == 4
        db.get_active_session_count.assert_called_once_with(auth.SESSION_MAX_HOURS)
        db.get_active_session_count.side_effect = RuntimeError("unavailable")
        with pytest.raises(RuntimeError, match="unavailable"):
            auth.Session.get_active_session_count()


def test_active_session_count_excludes_expired_memory_sessions():
    now = datetime.now(timezone.utc)
    sessions = {
        "active": SimpleNamespace(last_activity=now),
        "expired": SimpleNamespace(last_activity=now - timedelta(hours=25)),
    }
    with mock.patch.object(auth, "SESSION_BACKEND", "memory"), \
            mock.patch.object(auth, "SESSION_MAX_HOURS", 24), \
            mock.patch.object(auth, "_memory_sessions", sessions):
        assert auth.Session.get_active_session_count() == 1


def test_backup_integrity_requires_admin_and_checks_independent_manifest():
    payload = b"-- Investigation System Data Export (data-only)\n"
    digest = hashlib.sha256(payload).hexdigest()
    user = SimpleNamespace(is_admin=False)
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user):
        def verify(expected_digest):
            return client.post(
                "/api/database/verify-integrity",
                data={"expected_sha256": expected_digest, "expected_size": str(len(payload))},
                files={"file": ("backup.sql", payload, "application/sql")},
            )

        assert verify(digest).status_code == 403
        user.is_admin = True
        assert verify("0" * 64).status_code == 422
        response = verify(digest)
        assert response.status_code == 200
        assert response.json()["sha256"] == digest
        assert "restorability was not verified" in response.json()["message"]


def test_audit_export_is_admin_only_and_propagates_export_failures():
    user = SimpleNamespace(is_admin=True)
    client = TestClient(main.app, cookies={"session_token": "test"})
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=SimpleNamespace(is_admin=False)):
        assert client.get("/api/admin/audit-log/export").status_code == 403
        main.app.dependency_overrides[main.require_admin] = lambda: user
        try:
            def write_csv(output, **kwargs):
                output.write("Action\r\nupdated\r\n")
            with mock.patch.object(main.db, "export_audit_logs_csv", side_effect=write_csv):
                response = client.get("/api/admin/audit-log/export", params={"category": "auth"})
                assert response.status_code == 200
                assert response.text == "Action\r\nupdated\r\n"
            with mock.patch.object(main.db, "export_audit_logs_csv", side_effect=RuntimeError("unavailable")):
                assert client.get("/api/admin/audit-log/export").status_code == 500
        finally:
            main.app.dependency_overrides.pop(main.require_admin, None)


def test_remote_import_rejects_non_boolean_tls_and_backup_override():
    user = SimpleNamespace(is_admin=True)
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    body = {"remote_url": "https://example.test", "email": "admin@example.test",
            "password": "synthetic", "mode": "replace"}
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user):
        assert client.post("/api/database/remote-import", json={**body, "verify_tls": "false"}).status_code == 400
        assert client.post("/api/database/remote-import", json={**body, "allow_missing_backup": "true"}).status_code == 400
        assert client.post("/api/database/remote-import", json={**body, "remote_url": "http://example.test"}).status_code == 400
        assert client.post("/api/database/remote-test", json={**body, "remote_url": "http://example.test"}).status_code == 400


def test_remote_import_streams_with_verified_tls_and_transactional_history(tmp_path):
    payload = b"-- synthetic backup\n"
    captured = {}

    class LoginResponse:
        status_code = 200

        def json(self):
            return {"success": True}

    class ExportResponse:
        status_code = 200
        headers = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def aiter_bytes(self, chunk_size):
            yield payload[:8]
            yield payload[8:]

    class RemoteClient:
        def __init__(self, **kwargs):
            captured["verify"] = kwargs["verify"]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, *_args, **_kwargs):
            return LoginResponse()

        def stream(self, *_args, **_kwargs):
            return ExportResponse()

    manager = mock.Mock()
    manager.parse_export_metadata.return_value = {"source_instance": "synthetic"}
    manager.import_database.return_value = (True, "Imported", {})
    user = SimpleNamespace(is_admin=True, analyst_name="Admin", analyst_id=1,
                           email="admin@example.test")
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    body = {"remote_url": "https://example.test", "email": "admin@example.test",
            "password": "synthetic", "mode": "replace", "allow_missing_backup": True,
            "allow_private_remote_import": True}
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user), \
            mock.patch.object(main.httpx, "AsyncClient", RemoteClient), \
            mock.patch("socket.getaddrinfo", return_value=[(None, None, None, None, ("192.0.2.1", 443))]), \
            mock.patch("backup_io.tempfile.tempdir", str(tmp_path)), \
            mock.patch.object(main.db, "check_duplicate_import", return_value=None), \
            mock.patch.object(main.db, "add_import_history") as add_history, \
            mock.patch.object(main, "DatabaseManager", return_value=manager):
        response = client.post("/api/database/remote-import", json=body)
    assert response.status_code == 200
    assert captured["verify"] is True
    args, kwargs = manager.import_database.call_args
    assert args[:2] == (payload, "replace")
    assert kwargs["allow_missing_backup"] is True
    assert kwargs["audit_actor"]["email"] == user.email
    assert kwargs["import_history"]["export_hash"] == hashlib.sha256(payload).hexdigest()
    add_history.assert_not_called()
    assert list(tmp_path.iterdir()) == []


def test_webhook_secret_migration_requires_admin_and_passes_audit_actor():
    user = SimpleNamespace(is_admin=False, analyst_id=7, analyst_name="Admin",
                           email="admin@example.test")
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user), \
            mock.patch.object(main.db, "migrate_webhook_secrets", return_value={"migrated": 1, "next_after_id": None}) as migrate:
        assert client.post("/api/webhooks/migrate-secrets", json={}).status_code == 403
        migrate.assert_not_called()
        user.is_admin = True
        response = client.post("/api/webhooks/migrate-secrets", json={"after_id": 10, "limit": 25})
    assert response.status_code == 200
    migrate.assert_called_once_with(
        actor={"analyst_id": 7, "analyst_name": "Admin", "email": "admin@example.test"},
        after_id=10, limit=25,
    )


def test_webhook_test_enqueue_is_admin_only_and_audited_in_one_transaction():
    user = SimpleNamespace(is_admin=False, analyst_id=7, analyst_name="Admin",
                           email="admin@example.test")
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    conn = mock.MagicMock()
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user), \
            mock.patch.object(main.db, "get_connection", return_value=conn) as get_conn, \
            mock.patch.object(main.db, "return_connection") as release, \
            mock.patch.object(main.webhook_delivery_service, "enqueue_test", return_value=[42]) as enqueue:
        assert client.post("/api/webhooks/3/test").status_code == 403
        get_conn.assert_not_called()
        user.is_admin = True
        response = client.post("/api/webhooks/3/test")
    assert response.json() == {"delivery_ids": [42], "status": "queued"}
    assert enqueue.call_args.args[1] == 3
    conn.cursor.return_value.__enter__.return_value.execute.assert_called_once()
    conn.commit.assert_called_once()
    release.assert_called_once_with(conn)


def test_webhook_worker_waits_for_stop_after_running_delivery():
    async def run():
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        with mock.patch.object(main.webhook_delivery_service, "run_once",
                               side_effect=lambda: (loop.call_soon_threadsafe(stop.set), True)[1]) as deliver:
            await asyncio.wait_for(main._run_webhook_delivery_worker(stop), timeout=5)
        deliver.assert_called_once()

    asyncio.run(run())


def test_webhook_resume_requires_admin_and_reports_missing_subscription():
    user = SimpleNamespace(is_admin=False, analyst_id=7, analyst_name="Admin",
                           email="admin@example.test")
    client = TestClient(main.app, cookies={"session_token": "test", "csrf_token": "test"},
                        headers={"X-CSRF-Token": "test"})
    with mock.patch.object(main.Session, "get_session", return_value=user), \
            mock.patch.object(main, "get_current_user", return_value=user), \
            mock.patch.object(main.db, "resume_webhook_delivery", side_effect=[False, True]) as resume:
        assert client.post("/api/webhooks/3/resume").status_code == 403
        resume.assert_not_called()
        user.is_admin = True
        assert client.post("/api/webhooks/3/resume").status_code == 404
        result = client.post("/api/webhooks/3/resume")
    assert result.json() == {"failure_count_cleared": True, "enabled_unchanged": True,
                             "failed_deliveries_requeued": False}
    assert resume.call_args.kwargs["actor"]["analyst_id"] == 7
