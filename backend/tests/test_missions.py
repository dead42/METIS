import pathlib
import sys
import unittest
from unittest.mock import Mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import HTTPException

from db_management import DatabaseManager
from missions import get_mission, require_shared_origin, work_list_scope


class MissionAccessTests(unittest.TestCase):
    def test_nonmember_cannot_distinguish_restricted_mission_from_missing(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"visibility": "restricted", "can_edit": False, "owner_id": 1},
            None,
            None,
        ]
        for mission_id in (1, 2):
            with self.assertRaises(HTTPException) as error:
                get_mission(cursor, mission_id, 9)
            self.assertEqual((error.exception.status_code, error.exception.detail), (404, "Mission not found"))

    def test_archived_mission_preserves_read_access_but_blocks_record_writes(self):
        cursor = Mock()
        cursor.fetchone.return_value = {
            "visibility": "restricted", "owner_id": 2, "archived_at": "2026-01-01",
        }
        self.assertTrue(get_mission(cursor, 1, 2)["can_edit"])
        with self.assertRaises(HTTPException) as error:
            get_mission(cursor, 1, 2, write=True)
        self.assertEqual(error.exception.status_code, 409)

    def test_native_records_require_membership_in_an_active_shared_mission(self):
        cursor = Mock()
        for scenario, status in (
            ((("restricted", None, 2),), 409),
            ((("restricted", None, 1), None), 404),
            ((("shared", None, 1), None), 403),
            ((("shared", "2026-01-01", 2),), 409),
        ):
            with self.subTest(scenario=scenario):
                cursor.fetchone.side_effect = scenario
                with self.assertRaises(HTTPException) as error:
                    require_shared_origin(cursor, 1, 2)
                self.assertEqual(error.exception.status_code, status)
        cursor.fetchone.side_effect = [("shared", None, 1), (1,)]
        require_shared_origin(cursor, 1, 2)


class MissionImportTests(unittest.TestCase):
    def test_selecting_cases_requires_missions_if_the_dump_has_mission_origins(self):
        manager = DatabaseManager({})
        cursor = Mock()
        with self.assertRaisesRegex(ValueError, "mission dependencies: missions"):
            manager._import_merge(
                "INSERT INTO investigations (id, origin_mission_id) VALUES (10, 20);",
                cursor, Mock(), {}, "fixture", selected_tables={"investigations"},
            )
        cursor.execute.assert_not_called()

    def test_selecting_missions_requires_categories_for_linked_records(self):
        manager = DatabaseManager({})
        cursor = Mock()
        with self.assertRaisesRegex(ValueError, "mission dependencies: ipam_entries"):
            manager._import_merge(
                "INSERT INTO mission_assets (id, mission_id, asset_id) VALUES (10, 20, 30);",
                cursor, Mock(), {}, "fixture", selected_tables={"missions", "mission_assets"},
            )
        cursor.execute.assert_not_called()


class MissionWorkListTests(unittest.TestCase):
    def test_shared_scope_includes_origins_and_links(self):
        cursor = Mock()
        cursor.fetchone.return_value = {"id": 8, "owner_id": 2, "visibility": "shared"}
        sql, params = work_list_scope(cursor, "hunts", "h", 8, 2, False)
        self.assertIn("h.origin_mission_id = %s OR", sql)
        self.assertIn("link.hunt_id = h.id", sql)
        self.assertEqual(params, [8, 8])

    def test_restricted_scope_only_includes_links_and_requires_membership(self):
        cursor = Mock()
        mission = {"id": 8, "owner_id": 2, "visibility": "restricted"}
        cursor.fetchone.side_effect = [mission, (1,), mission, None]
        sql, params = work_list_scope(cursor, "investigations", "investigations", 8, 3, False)
        self.assertNotIn("origin_mission_id", sql)
        self.assertIn("link.investigation_id = investigations.id", sql)
        self.assertEqual(params, [8])
        with self.assertRaises(HTTPException) as error:
            work_list_scope(cursor, "investigations", "investigations", 8, 3, False)
        self.assertEqual(error.exception.status_code, 404)

    def test_global_work_list_excludes_mission_origins_without_a_membership_lookup(self):
        cursor = Mock()
        self.assertEqual(work_list_scope(cursor, "hunts", "h", None, None, True),
                         ("h.origin_mission_id IS NULL", []))
        cursor.execute.assert_not_called()
