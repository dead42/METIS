import ast
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from ipam_dashboard_routes import build_ipam_dashboard_router


def test_main_registers_authenticated_dashboard_explorer():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "ipam_dashboard_routes"
        and any(alias.name == "build_ipam_dashboard_router" for alias in node.names)
        for node in tree.body
    )
    registration = next(
        node for node in tree.body
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == "include_router"
        and node.value.args
        and isinstance(node.value.args[0], ast.Call)
        and isinstance(node.value.args[0].func, ast.Name)
        and node.value.args[0].func.id == "build_ipam_dashboard_router"
    )

    def deny():
        raise HTTPException(401, "Not authenticated")

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query):
            self.query = query

        def fetchone(self):
            if "total_interfaces" in self.query:
                return {"total_interfaces": 2}
            return {"total_entries": 5}

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def rollback(self):
            pass

    class DB:
        def get_connection(self):
            return Connection()

        def return_connection(self, conn):
            pass

    app = FastAPI()
    namespace = {
        "app": app, "db": DB(), "require_auth": deny,
        "build_ipam_dashboard_router": build_ipam_dashboard_router,
    }
    exec(compile(ast.Module(body=[registration], type_ignores=[]), "<registration>", "exec"), namespace)
    with TestClient(app) as client:
        assert client.get("/api/ipam/explorer/summary").status_code == 401
        app.dependency_overrides[deny] = lambda: None
        response = client.get("/api/ipam/explorer/summary")
        assert response.status_code == 200
        assert response.json()["summary"] == {"total_entries": 5, "total_interfaces": 2}
