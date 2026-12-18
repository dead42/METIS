import ast
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

import ipam_inventory_routes
import ipam_workspace_discovery_routes
from ipam_grouped_routes import build_grouped_inventory_router
from ipam_inventory_routes import _conditions, build_ipam_inventory_router
from ipam_workspace_discovery_routes import build_ipam_workspace_discovery_router
from ipam_workspace_interface_routes import build_ipam_workspace_interface_router
from ipam_workspace_export_routes import build_ipam_workspace_export_router
from ipam_workspace_import_routes import build_ipam_workspace_import_router
from models import IPAMBulkUpdateRequest


def test_bulk_contract_accepts_location_and_baseline_hash_but_rejects_unknown_fields():
    request = IPAMBulkUpdateRequest(updates=[{
        "id": 7, "changes": {"network_location": "Lab", "baseline_os_hash": "hash"}
    }])
    assert request.updates[0].changes["network_location"] == "Lab"
    with pytest.raises(ValidationError):
        IPAMBulkUpdateRequest(updates=[{"id": 7, "changes": {"origin_mission_id": 1}}])


def test_workspace_discovery_router_registration_enforces_auth_and_scan_permission(monkeypatch):
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registration = next(
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
        and node.value.args[0].func.id == "build_ipam_workspace_discovery_router"
    )
    permission_definition = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef)
        and node.name == "require_ipam_discovery_permission"
    )
    assert registration.lineno > permission_definition.lineno

    def deny_auth():
        raise HTTPException(401, "Not authenticated")

    def deny_scan(user, operation):
        assert operation == "ipam_discovery_scan"
        raise HTTPException(403, "Denied")

    monkeypatch.setattr(ipam_workspace_discovery_routes, "create_workspace_scan",
                        lambda *args: pytest.fail("Unauthorized scan was invoked"))
    app = FastAPI()
    namespace = {"app": app, "db": object(), "ds_manager": object(), "require_auth": deny_auth,
                 "require_ipam_discovery_permission": deny_scan,
                 "build_ipam_workspace_discovery_router": build_ipam_workspace_discovery_router}
    exec(compile(ast.Module(body=[registration], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        body = {"entry_ids": [7], "ports": [443]}
        assert client.post("/api/ipam/workspaces/1/scans", json=body).status_code == 401
        app.dependency_overrides[deny_auth] = lambda: SimpleNamespace(
            analyst_id=1, analyst_name="Analyst", email="analyst@example.test")
        assert client.post("/api/ipam/workspaces/1/scans", json=body).status_code == 403


def test_workspace_interface_router_registration_requires_auth():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registration = next(
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
        and node.value.args[0].func.id == "build_ipam_workspace_interface_router"
    )
    def deny_auth():
        raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    namespace = {"app": app, "db": object(), "require_auth": deny_auth,
                 "build_ipam_workspace_interface_router": build_ipam_workspace_interface_router}
    exec(compile(ast.Module(body=[registration], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.get("/api/ipam/workspaces/1/7/interfaces").status_code == 401
        assert client.post("/api/ipam/workspaces/1/7/interfaces",
                           json={"interface_name": "eth0"}).status_code == 401


def test_workspace_export_router_registration_requires_auth():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registration = next(
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
        and node.value.args[0].func.id == "build_ipam_workspace_export_router"
    )
    def deny_auth():
        raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    namespace = {"app": app, "db": object(), "require_auth": deny_auth,
                 "build_ipam_workspace_export_router": build_ipam_workspace_export_router}
    exec(compile(ast.Module(body=[registration], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.get("/api/ipam/workspaces/1/export").status_code == 401


def test_workspace_import_router_registration_requires_auth():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registration = next(
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
        and node.value.args[0].func.id == "build_ipam_workspace_import_router"
    )
    def deny_auth():
        raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    namespace = {"app": app, "db": object(), "require_auth": deny_auth,
                 "build_ipam_workspace_import_router": build_ipam_workspace_import_router}
    exec(compile(ast.Module(body=[registration], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.post("/api/ipam/workspaces/1/import",
                           files={"file": ("sample.csv", b"sample", "text/csv")}).status_code == 401


def test_grouped_router_and_inline_clear_remain_authenticated(monkeypatch):
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    registrations = [
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "include_router"
        and node.value.args and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
    ]
    grouped = next(node for node in registrations
                   if node.value.args[0].func.id == "build_grouped_inventory_router")
    inventory = next(node for node in registrations
                     if node.value.args[0].func.id == "build_ipam_inventory_router")
    assert grouped.lineno < inventory.lineno
    assert any(node.value.args[0].func.id == "build_ipam_dashboard_router" for node in registrations)

    def deny():
        raise HTTPException(401, "Not authenticated")

    changes, audit = [], []
    def clear(db, entry_id, field, expected, actor, **kwargs):
        changes.append((entry_id, field, expected, actor, kwargs))
        if expected == "stale":
            raise ipam_inventory_routes.StaleIPAMFieldError()
        return True

    monkeypatch.setattr(ipam_inventory_routes, "clear_ipam_field", clear)
    db = SimpleNamespace(add_audit_log=lambda **kwargs: audit.append(kwargs))
    app = FastAPI()
    namespace = {"app": app, "db": db, "require_auth": deny, "_conditions": _conditions,
                 "build_ipam_inventory_router": build_ipam_inventory_router,
                 "build_grouped_inventory_router": build_grouped_inventory_router}
    exec(compile(ast.Module(body=[grouped], type_ignores=[]), "<registration>", "exec"), namespace)
    exec(compile(ast.Module(body=[inventory], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "system_name"}).status_code == 401
        assert client.get("/api/ipam/inventory/grouped").status_code == 401
        assert client.get("/api/ipam/inventory/grouped/export").status_code == 401
        app.dependency_overrides[deny] = lambda: SimpleNamespace(
            analyst_id=1, analyst_name="Analyst", email="analyst@example.test")
        response = client.post("/api/ipam/inventory/7/clear-field",
                               json={"field": "system_name", "expected_value": "original"})
        assert response.status_code == 200 and response.json() == {"id": 7, "cleared": "system_name"}
        assert changes[0][:3] == (7, "system_name", "original")
        assert changes[0][4] == {"mission_id": None, "audit_action": True}
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "system_name"}).status_code == 422
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "system_name", "expected_value": "stale"}).status_code == 409
        assert not audit
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "vlan", "expected_value": 0}).status_code == 200
        assert changes[-1][2] == 0
        assert client.post("/api/ipam/inventory/7/clear-field",
                           json={"field": "vlan", "expected_value": True}).status_code == 422
        assert client.post("/api/ipam/inventory/7/clear-field", json={"field": "network"}).status_code == 422
        assert client.post("/api/ipam/inventory/grouped/7/clear-field",
                           json={"field": "system_name"}).status_code == 404
