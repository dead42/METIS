"""Router contract tests using a fake connection, without a database."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ipam_dashboard_routes import build_ipam_dashboard_router


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self.one = None
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, statement, params=None):
        if "AS subnet_version FROM ipam_entries" in statement:
            self.one = self.db.subnet
        elif "max(e.id)" in statement:
            self.db.enumerations += 1
            self.one = {"max_id": 9}
        elif "SELECT e.id FROM ipam_entries" in statement:
            self.db.enumerations += 1
            after, upper, limit = params[-3:]
            self.rows = [{"id": item} for item in (2, 3, 9) if after < item <= upper][:limit]
        elif not statement.startswith("SET TRANSACTION"):
            raise AssertionError(f"Unexpected query: {statement}")

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, db):
        self.db = db

    def cursor(self, **kwargs):
        return FakeCursor(self.db)

    def rollback(self):
        self.db.rollbacks += 1


class FakeDB:
    def __init__(self):
        self.subnet = {"id": 1, "network": "10.0.0.0/24", "location": "A", "subnet_version": "10"}
        self.enumerations = 0
        self.rollbacks = 0

    def get_connection(self):
        return FakeConnection(self)

    def return_connection(self, conn):
        pass


@pytest.fixture
def api():
    db = FakeDB()
    app = FastAPI()
    app.include_router(build_ipam_dashboard_router(db, lambda: True))
    with TestClient(app) as client:
        yield client, db


PARAMS = {"expected_network": "10.0.0.0/24", "expected_location": "A",
          "expected_subnet_version": "10", "ids_after": 0, "limit": 2}


@pytest.mark.parametrize("changed", [
    {"network": "10.1.0.0/24"}, {"location": "B"}, {"subnet_version": "11"}, None,
])
def test_stale_or_deleted_subnet_rejects_enumeration(api, changed):
    client, db = api
    if changed is None:
        db.subnet = None
    else:
        db.subnet.update(changed)
    response = client.get("/api/ipam/explorer/subnet/1", params=PARAMS)
    assert response.status_code == 409
    assert "reopen" in response.json()["detail"]
    assert db.enumerations == 0
    assert db.rollbacks == 1


def test_identity_required_and_checked_on_every_page(api):
    client, db = api
    assert client.get("/api/ipam/explorer/subnet/1", params={"ids_after": 0}).status_code == 422
    first = client.get("/api/ipam/explorer/subnet/1", params=PARAMS)
    assert first.json() == {"ids": [2, 3], "ids_until": 9}
    db.subnet["subnet_version"] = "11"
    response = client.get("/api/ipam/explorer/subnet/1", params={
        **PARAMS, "ids_after": 3, "ids_until": 9,
    })
    assert response.status_code == 409
    assert db.enumerations == 2


def test_stale_identity_also_blocks_normal_subnet_page(api):
    client, db = api
    db.subnet["network"] = "10.1.0.0/24"
    response = client.get("/api/ipam/explorer/subnet/1", params={
        key: value for key, value in PARAMS.items() if key != "ids_after"
    })
    assert response.status_code == 409
    assert db.enumerations == 0
