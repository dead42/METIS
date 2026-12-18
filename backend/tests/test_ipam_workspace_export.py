"""Workspace spreadsheet export checks using only the dedicated disposable fixture."""

import csv
import io

import openpyxl
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from backend.tests import test_ipam_workspace_interfaces as fixtures
from ipam_workspace_export_routes import build_ipam_workspace_export_router


class WorkspaceExportTests(fixtures.WorkspaceInterfaceTests):
    def setUp(self):
        super().setUp()
        with self.conn.cursor() as cur:
            cur.execute("""
                ALTER TABLE analyst_profiles ADD COLUMN email TEXT;
                ALTER TABLE ipam_entries
                    ADD COLUMN system_name TEXT, ADD COLUMN vlan INTEGER, ADD COLUMN interface TEXT,
                    ADD COLUMN mac_address TEXT, ADD COLUMN device_type TEXT, ADD COLUMN os TEXT,
                    ADD COLUMN os_hash TEXT, ADD COLUMN baseline_os_hash TEXT, ADD COLUMN description TEXT,
                    ADD COLUMN has_elastic BOOLEAN DEFAULT FALSE, ADD COLUMN has_hx BOOLEAN DEFAULT FALSE,
                    ADD COLUMN has_sysmon BOOLEAN DEFAULT FALSE, ADD COLUMN has_vuln_scan BOOLEAN DEFAULT FALSE,
                    ADD COLUMN has_ktc BOOLEAN DEFAULT FALSE, ADD COLUMN criticality TEXT,
                    ADD COLUMN security_zone TEXT, ADD COLUMN gateway TEXT,
                    ADD COLUMN dhcp_enabled BOOLEAN DEFAULT FALSE, ADD COLUMN dhcp_range_start TEXT,
                    ADD COLUMN dhcp_range_end TEXT, ADD COLUMN dns_primary TEXT, ADD COLUMN dns_secondary TEXT,
                    ADD COLUMN comments JSONB DEFAULT '[]'::jsonb, ADD COLUMN owner_analyst_id INTEGER,
                    ADD COLUMN first_observed_at TIMESTAMPTZ, ADD COLUMN last_observed_at TIMESTAMPTZ;
                UPDATE ipam_entries SET system_name = 'scope-one', description = '=1+1' WHERE id = 1;
            """)
        self.conn.commit()

        def require_auth(request: Request):
            if request.headers.get("authorization") != "test":
                raise HTTPException(401, "Not authenticated")
            return self.user

        app = FastAPI()
        app.include_router(build_ipam_workspace_export_router(self, require_auth))
        self.export_client = TestClient(app, headers={"authorization": "test"})
        self.addCleanup(self.export_client.close)
        self.path = "/api/ipam/workspaces/1/export"

    def test_scoped_csv_preserves_origin_and_existing_headers(self):
        response = self.export_client.get(self.path + "?format=csv")
        self.assertEqual(response.status_code, 200)
        rows = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["Entry ID"], rows[0]["Origin Mission ID"]), ("1", "1"))
        self.assertEqual(rows[0]["Description"], "'=1+1")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(
            self.export_client.get(self.path + "?format=csv&search=nonexistent").content.decode("utf-8-sig"))))), 0)
        self.assertEqual(self.export_client.get(self.path, headers={"authorization": ""}).status_code, 401)
        self.assertEqual(self.export_client.get("/api/ipam/workspaces/3/export").status_code, 404)

    def test_scoped_xlsx_includes_unambiguous_interface_provenance(self):
        response = self.export_client.get(self.path)
        self.assertEqual(response.status_code, 200)
        book = openpyxl.load_workbook(io.BytesIO(response.content), data_only=True)
        data = list(book["IPAM Entries"].values)
        record = dict(zip(data[0], data[1]))
        self.assertEqual((record["Origin Mission ID"], record["Entry ID"]), (1, 1))
        interfaces = list(book["Device Interfaces"].values)
        rows = [dict(zip(interfaces[0], row)) for row in interfaces[1:]]
        self.assertEqual({row["Interface ID"] for row in rows}, {1, -1})
        self.assertTrue(all((row["Origin Mission ID"], row["Parent Entry ID"], row["Network Location"]) ==
                            (1, 1, "a") for row in rows))
