import ast
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

import ipam_inventory_routes
from ipam_inventory_routes import build_ipam_inventory_router


def test_grouped_router_unmounted_but_inline_clear_remains_authenticated(monkeypatch):
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registrations = [
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
    ]
    assert not any(node.value.args[0].func.id == "build_grouped_inventory_router" for node in registrations)
    inventory = next(node for node in registrations
                     if node.value.args[0].func.id == "build_ipam_inventory_router")
    assert any(node.value.args[0].func.id == "build_ipam_dashboard_router" for node in registrations)

    def deny():
        raise HTTPException(401, "Not authenticated")

    changes, audit = [], []
    def clear(db, entry_id, field, expected, actor):
        changes.append((entry_id, field, expected, actor))
        if expected == "stale":
            raise ipam_inventory_routes.StaleIPAMFieldError()
        return True

    monkeypatch.setattr(ipam_inventory_routes, "clear_ipam_field", clear)
    db = SimpleNamespace(add_audit_log=lambda **kwargs: audit.append(kwargs))
    app = FastAPI()
    namespace = {"app": app, "db": db, "require_auth": deny,
                 "build_ipam_inventory_router": build_ipam_inventory_router}
    exec(compile(ast.Module(body=[inventory], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "system_name"}).status_code == 401
        app.dependency_overrides[deny] = lambda: SimpleNamespace(
            analyst_id=1, analyst_name="Analyst", email="analyst@example.test")
        response = client.post("/api/ipam/inventory/7/clear-field",
                               json={"field": "system_name", "expected_value": "original"})
        assert response.status_code == 200 and response.json() == {"id": 7, "cleared": "system_name"}
        assert changes[0][:3] == (7, "system_name", "original")
        assert audit[0]["action"] == "update_ipam_entry"
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "system_name"}).status_code == 422
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "system_name", "expected_value": "stale"}).status_code == 409
        assert len(audit) == 1
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "vlan", "expected_value": 0}).status_code == 200
        assert changes[-1][2] == 0
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "vlan", "expected_value": True}).status_code == 422
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "network"}).status_code == 422
        assert client.get("/api/ipam/inventory/grouped").status_code in (404, 422)
        assert client.get("/api/ipam/inventory/grouped/export").status_code == 404
        assert client.post("/api/ipam/inventory/grouped/7/clear-field",
                           json={"field": "system_name"}).status_code == 404
