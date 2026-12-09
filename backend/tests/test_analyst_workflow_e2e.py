"""End-to-end workflow check through the real HTTP stack and database.

Covers the paths an analyst depends on daily: sign-in, CSRF enforcement,
editing an investigation, restricted-mission privacy, report export, sign-out.
"""

import pathlib
import sys
import unittest
import uuid
from io import BytesIO
from zipfile import ZipFile

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as app_main
from auth import PasswordManager

PASSWORD = "Workflow-Check-71!"


class AnalystWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suffix = uuid.uuid4().hex[:8]
        cls.cleanup = {"investigations": [], "missions": [], "analyst_profiles": []}
        password_hash = PasswordManager.hash_password(PASSWORD)
        cls.owner = cls._sign_in_new_analyst("owner", password_hash)
        cls.outsider = cls._sign_in_new_analyst("outsider", password_hash)

    @classmethod
    def _sign_in_new_analyst(cls, role, password_hash):
        email = f"{role}-{cls.suffix}@workflow.example"
        conn = app_main.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO analyst_profiles (first_name, last_name, team_name, location, email, password_hash) "
                "VALUES (%s, 'Workflow', 'Test', 'Test', %s, %s) RETURNING id",
                (role.title(), email, password_hash),
            )
            cls.cleanup["analyst_profiles"].append(cursor.fetchone()[0])
            conn.commit()
        finally:
            app_main.db.return_connection(conn)

        # Session cookies are Secure, so the client must speak https to keep them.
        client = TestClient(app_main.app, base_url="https://testserver")
        response = client.post("/api/auth/login", data={"email": email, "password": PASSWORD})
        assert response.status_code == 200, response.text
        client.headers["X-CSRF-Token"] = client.cookies.get("csrf_token")
        return client

    @classmethod
    def tearDownClass(cls):
        conn = app_main.db.get_connection()
        try:
            cursor = conn.cursor()
            for table in ("missions", "investigations", "analyst_profiles"):
                cursor.execute(f"DELETE FROM {table} WHERE id = ANY(%s)", (cls.cleanup[table],))
            conn.commit()
        finally:
            app_main.db.return_connection(conn)

    def _create_investigation(self):
        response = self.owner.post("/api/investigations", json={
            "title": f"Workflow case {self.suffix}",
            "description": "Suspicious DNS queries from a workstation.",
            "incident_type": "Malware",
            "severity": "Medium",
            "status": "Open",
            "analyst": "Owner Workflow",
        })
        self.assertEqual(response.status_code, 200, response.text)
        investigation_id = response.json()["id"]
        self.cleanup["investigations"].append(investigation_id)
        return investigation_id

    def test_attack_map_revision_rejects_stale_saves_and_invalid_edges(self):
        investigation_id = self._create_investigation()
        url = f"/api/investigations/{investigation_id}/attack-map"
        node = {"id": "a", "type": "server", "label": "Host", "x": 1, "y": 2}
        document = {"nodes": [node], "connections": [], "base_revision": 0}
        first = self.owner.put(url, json=document)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["revision"], 1)
        stale = self.owner.put(url, json=document)
        self.assertEqual(stale.status_code, 409, stale.text)
        invalid = self.owner.put(url, json={
            **document, "base_revision": 1,
            "connections": [{"id": "edge", "from": "a", "to": "missing"}],
        })
        self.assertEqual(invalid.status_code, 400, invalid.text)
        saved = self.owner.get(f"/api/investigations/{investigation_id}").json()["attack_map"]
        self.assertEqual(saved["revision"], 1)
        self.assertEqual(saved["connections"], [])

    def test_attack_map_candidates_include_real_findings(self):
        investigation_id = self._create_investigation()
        finding = self.owner.post(f"/api/investigations/{investigation_id}/comments", json={
            "analyst": "Owner Workflow", "comment_type": "finding", "comment": "Reviewed event.",
        })
        self.assertEqual(finding.status_code, 200, finding.text)
        candidates = self.owner.get(f"/api/investigations/{investigation_id}/attack-map/candidates")
        self.assertEqual(candidates.status_code, 200, candidates.text)
        self.assertIn(
            {"id": f"finding:{finding.json()['id']}", "text": "Reviewed event."},
            candidates.json()["evidence"],
        )
        self.assertEqual(candidates.json()["connections"], [])

    def test_attack_map_finding_must_belong_to_case(self):
        first = self._create_investigation()
        second = self._create_investigation()
        def add_comment(case_id, kind):
            response = self.owner.post(f"/api/investigations/{case_id}/comments", json={
                "analyst": "Owner Workflow", "comment_type": kind, "comment": "Review note.",
            })
            self.assertEqual(response.status_code, 200, response.text)
            return response.json()["id"]

        valid = add_comment(first, "finding")
        wrong_case = add_comment(second, "finding")
        wrong_type = add_comment(first, "general")
        document = {
            "base_revision": 0,
            "nodes": [{"id": name, "label": name, "x": i * 100, "y": 0} for i, name in enumerate(("a", "b"))],
            "connections": [{"id": "c", "from": "a", "to": "b"}],
        }
        url = f"/api/investigations/{first}/attack-map"
        for invalid in (wrong_case, wrong_type, 99999999):
            document["connections"][0]["evidence_comment_id"] = invalid
            result = self.owner.put(url, json=document)
            self.assertEqual(result.status_code, 400, result.text)
        document["connections"][0]["evidence_comment_id"] = valid
        result = self.owner.put(url, json=document)
        self.assertEqual(result.status_code, 200, result.text)
        conn = app_main.db.get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM investigation_comments WHERE id = %s", (valid,))
            conn.commit()
        finally:
            app_main.db.return_connection(conn)
        document["base_revision"] = 1
        result = self.owner.put(url, json=document)
        self.assertEqual(result.status_code, 200, result.text)

    def test_merging_attack_maps_invalidates_open_editors(self):
        target = self._create_investigation()
        source = self._create_investigation()
        for case_id, node_id in ((target, "a"), (source, "b")):
            response = self.owner.put(f"/api/investigations/{case_id}/attack-map", json={
                "nodes": [{"id": node_id, "type": "server", "label": node_id, "x": 1, "y": 2}],
                "connections": [], "base_revision": 0,
            })
            self.assertEqual(response.status_code, 200, response.text)
        result = app_main.db.merge_investigations(target, source, {"id": None, "name": "Test"})
        self.assertTrue(result)
        merged = self.owner.get(f"/api/investigations/{target}").json()["attack_map"]
        self.assertEqual(merged["revision"], 2)
        self.assertEqual({node["id"] for node in merged["nodes"]}, {"a", "b"})
        stale = self.owner.put(f"/api/investigations/{target}/attack-map", json={
            "nodes": [], "connections": [], "base_revision": 1,
        })
        self.assertEqual(stale.status_code, 409, stale.text)

    def test_state_change_without_csrf_header_is_rejected(self):
        response = self.owner.post(
            "/api/missions",
            json={"name": "No token", "kind": "threat_hunt"},
            headers={"X-CSRF-Token": ""},
        )

        self.assertEqual(response.status_code, 403, response.text)

    def test_investigation_edit_is_persisted_and_exported(self):
        investigation_id = self._create_investigation()

        update = self.owner.put(f"/api/investigations/{investigation_id}", json={
            "status": "In Progress",
            "initial_findings": "Resolver logs confirm the queries.",
        })
        self.assertEqual(update.status_code, 200, update.text)

        saved = self.owner.get(f"/api/investigations/{investigation_id}").json()
        self.assertEqual(saved["status"], "In Progress")
        self.assertEqual(saved["initial_findings"], "Resolver logs confirm the queries.")

        options = {"investigation_ids": [investigation_id]}
        csv_export = self.owner.post("/api/investigations/export/csv", json=options)
        self.assertEqual(csv_export.status_code, 200, csv_export.text)
        self.assertIn(f"Workflow case {self.suffix}", csv_export.text)

        pdf_export = self.owner.post("/api/investigations/export/pdf", json=options)
        self.assertEqual(pdf_export.status_code, 200, pdf_export.text[:300])
        self.assertTrue(pdf_export.content.startswith(b"%PDF"))

    def test_attack_map_is_exported_in_pdf_and_word(self):
        investigation_id = self._create_investigation()
        document = {
            "base_revision": 0,
            "nodes": [
                {"id": "a", "type": "identity", "label": "Account", "x": 20, "y": 50, "indicator_value": "analyst@example.test"},
                {"id": "b", "type": "cloud", "label": "Cloud", "x": 200, "y": 50, "ipam": {"network": "192.0.2.1"}},
            ],
            "zones": [{"id": "z", "label": "Internal zone", "x": 0, "y": 0, "w": 250, "h": 120, "color": "teal"}],
            "connections": [{
                "id": "c", "from": "a", "to": "b", "label": "Authentication",
                "evidence_status": "analyst_assessed", "evidence": "Analyst note",
                "source": "Case evidence", "step": 2, "technique": "T1078",
            }],
        }
        saved = self.owner.put(f"/api/investigations/{investigation_id}/attack-map", json=document)
        self.assertEqual(saved.status_code, 200, saved.text)
        options = {"investigation_ids": [investigation_id]}
        pdf = self.owner.post("/api/investigations/export/pdf", json=options)
        self.assertEqual(pdf.status_code, 200, pdf.text[:300])
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        word = self.owner.post("/api/investigations/export/docx", json=options)
        self.assertEqual(word.status_code, 200, word.text[:300])
        with ZipFile(BytesIO(word.content)) as archive:
            xml = archive.read("word/document.xml").decode("utf-8")
        for expected in ("Internal zone", "Authentication", "analyst_assessed", "T1078", "Analyst note", "Case evidence", "analyst@example.test", "192.0.2.1"):
            self.assertIn(expected, xml)

    def test_restricted_mission_is_hidden_from_non_members(self):
        created = self.owner.post("/api/missions", json={
            "name": f"Restricted {self.suffix}", "kind": "incident_operation", "visibility": "restricted",
        })
        self.assertEqual(created.status_code, 201, created.text)
        mission_id = created.json()["id"]
        self.cleanup["missions"].append(mission_id)

        self.assertEqual(self.owner.get(f"/api/missions/{mission_id}").status_code, 200)
        self.assertEqual(self.outsider.get(f"/api/missions/{mission_id}").status_code, 404)
        listed = [mission["id"] for mission in self.outsider.get("/api/missions").json()]
        self.assertNotIn(mission_id, listed)

    def test_zz_sign_out_ends_the_session(self):
        self.assertEqual(self.outsider.get("/api/auth/me").status_code, 200)

        self.assertEqual(self.outsider.post("/api/auth/logout").status_code, 200)

        self.assertEqual(self.outsider.get("/api/missions").status_code, 401)


if __name__ == "__main__":
    unittest.main()
