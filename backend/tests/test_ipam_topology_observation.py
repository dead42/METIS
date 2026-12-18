"""Topology provenance and route revalidation, with synthetic inventory only."""
import ast
import copy
import ipaddress
import logging
import pathlib
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from fastapi import Cookie, HTTPException, Query
from fastapi.responses import JSONResponse

BACKEND = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from ipam_topology_observation import (attach_inventory_observations, bind_layer_inventory_versions,
                                       strip_snapshot_observations)
from models import IPAMEntryUpdate, IPAMBulkUpdateRequest


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.entry = {"id": 7, "network": "192.0.2.5/32", "network_location": "A",
                      "topology_inventory_version": "100",
                      "last_observed_at": datetime(2026, 1, 1, tzinfo=timezone.utc)}
        self.node = {"ip": "192.0.2.5", "ipamEntryId": 7, "location": "A",
                     "_inventoryVersion": "100",
                     "inventoryObservation": {"entryId": 999}}

    def test_exact_host_current_entry_only_and_unknown_is_null(self):
        graph = {"nodes": [copy.deepcopy(self.node)]}
        attach_inventory_observations(graph, [self.entry])
        self.assertEqual(graph["nodes"][0]["inventoryObservation"], {
            "entryId": 7, "lastObservedAt": "2026-01-01T00:00:00+00:00",
            "provenance": "ipam_inventory_observation",
        })
        self.entry["last_observed_at"] = None
        graph = {"nodes": [copy.deepcopy(self.node)]}
        attach_inventory_observations(graph, [self.entry])
        self.assertIsNone(graph["nodes"][0]["inventoryObservation"]["lastObservedAt"])

    def test_ambiguous_moved_deleted_subnet_and_invalid_times_are_omitted(self):
        cases = [
            [], [dict(self.entry, network_location="B")],
            [dict(self.entry, id=8)], [dict(self.entry, network="192.0.2.0/24")],
            [self.entry, dict(self.entry, id=8, network_location="B")],
            [self.entry, dict(self.entry, id=8, network="192.0.2.5")],
            [dict(self.entry, topology_inventory_version="101")],
            [dict(self.entry, last_observed_at="2999-01-01T00:00:00Z")],
            [dict(self.entry, last_observed_at="2026-01-01T00:00:00")],
        ]
        for entries in cases:
            with self.subTest(entries=entries):
                graph = {"nodes": [copy.deepcopy(self.node)]}
                attach_inventory_observations(graph, entries)
                self.assertNotIn("inventoryObservation", graph["nodes"][0])

    def test_layer_entry_is_attributed_but_aggregate_service_is_not(self):
        graph = {"nodes": [
            {"kind": "ipam_entry", "network": "192.0.2.5", "ipam_entry_ids": [7]},
            {"kind": "observed_service", "network": "192.0.2.5", "ipam_entry_ids": [7]},
        ]}
        bind_layer_inventory_versions(graph, [self.entry])
        attach_inventory_observations(graph, [self.entry])
        self.assertEqual(graph["nodes"][0]["inventoryObservation"]["entryId"], 7)
        self.assertNotIn("inventoryObservation", graph["nodes"][1])

    def test_ipv6_exact_host_and_version_change_fail_closed(self):
        entry = dict(self.entry, network="2001:db8::1/128")
        node = dict(self.node, ip="2001:db8::1")
        graph = {"nodes": [node]}
        attach_inventory_observations(graph, [entry])
        self.assertEqual(node["inventoryObservation"]["entryId"], 7)
        node = dict(self.node, ip="2001:db8::1")
        attach_inventory_observations({"nodes": [node]},
                                      [dict(entry, topology_inventory_version="101")])
        self.assertNotIn("inventoryObservation", node)
        self.assertNotIn("_inventoryVersion", node)

    def test_snapshot_strips_untrusted_annotations(self):
        graph = {"nodes": [copy.deepcopy(self.node)], "links": [
            {"linkObservation": {"lastObservedAt": "2026-01-01T00:00:00Z"}}]}
        strip_snapshot_observations(graph)
        self.assertNotIn("inventoryObservation", graph["nodes"][0])
        self.assertNotIn("linkObservation", graph["links"][0])


class RouteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tree = ast.parse((BACKEND / "main.py").read_text(encoding="utf-8"))
        names = {"get_ipam_topology", "get_ipam_topology_layer", "expand_ipam_topology",
                 "get_latest_topology", "get_topology_snapshot", "update_ipam_entry",
                 "bulk_update_ipam_entries", "update_ipam_location"}
        nodes = [node for node in tree.body
                 if isinstance(node, ast.AsyncFunctionDef) and node.name in names]
        for node in nodes:
            node.decorator_list = []
        module = ast.Module(body=[ast.ImportFrom(module="__future__",
                            names=[ast.alias(name="annotations")], level=0)] + nodes,
                            type_ignores=[])
        ast.fix_missing_locations(module)
        self.user = SimpleNamespace(analyst_id=3, analyst_name="Actor", email="actor@example.test")
        self.db = MagicMock()
        self.db.get_all_ipam_entries_basic.return_value = [{
            "id": 7, "network": "192.0.2.5", "network_location": "A",
            "topology_inventory_version": "100",
            "last_observed_at": "2026-01-01T00:00:00Z",
        }]
        self.graph = {"nodes": [{"ip": "192.0.2.5", "ipamEntryId": 7,
                                  "location": "A", "_inventoryVersion": "100",
                                  "inventoryObservation": {"entryId": 999}}],
                      "links": []}
        self.scan = AsyncMock(side_effect=lambda *a, **k: copy.deepcopy(self.graph))
        self.expand = AsyncMock(side_effect=lambda *a, **k: copy.deepcopy(self.graph))
        self.env = {
            "Cookie": Cookie, "Query": Query, "HTTPException": HTTPException, "JSONResponse": JSONResponse,
            "datetime": datetime, "timezone": timezone, "ipaddress": ipaddress,
            "get_current_user": lambda token: self.user if token else None,
            "db": self.db, "ds_manager": object(), "logger": logging.getLogger("test"),
            "run_topology_scan": self.scan, "expand_topology_neighbors": self.expand,
            "attach_inventory_observations": attach_inventory_observations,
            "bind_layer_inventory_versions": bind_layer_inventory_versions,
            "strip_snapshot_observations": strip_snapshot_observations,
            "VALID_TIME_RANGES": {"7d"}, "VALID_TOPOLOGY_LAYERS": {"l1"},
            "normalize_ipam_time_range": lambda value: {"effective_time_range": value},
            "build_layered_topology": lambda *args: copy.deepcopy(self.graph),
            "NETWORK_DEVICE_TYPES": set(),
        }
        exec(compile(module, str(BACKEND / "main.py"), "exec"), self.env)

    async def test_live_and_expansion_revalidate_current_inventory(self):
        live = await self.env["get_ipam_topology"](
            start="2026-01-01T00:00:00Z", end="2026-01-02T00:00:00Z", session_token="x")
        self.assertEqual(live["nodes"][0]["inventoryObservation"]["entryId"], 7)
        self.db.get_all_ipam_entries_basic.assert_called_with(global_only=True)
        self.db.get_all_ipam_entries_basic.return_value = []
        expanded = await self.env["expand_ipam_topology"](
            seed_ip="192.0.2.5", session_token="x")
        self.assertNotIn("inventoryObservation", expanded["nodes"][0])

    async def test_latest_and_individual_snapshots_discard_historical_annotations(self):
        graph = copy.deepcopy(self.graph)
        graph["links"] = [{"linkObservation": {"lastObservedAt": "2026-01-01T00:00:00Z"}}]
        snapshot = {"id": 1, "created_at": datetime(2026, 1, 1), "time_range": "7d",
                    "snapshot_data": graph}
        self.db.get_latest_topology_snapshot.return_value = copy.deepcopy(snapshot)
        self.db.get_topology_snapshot.return_value = copy.deepcopy(snapshot)
        latest = await self.env["get_latest_topology"](session_token="x")
        single = await self.env["get_topology_snapshot"](1, session_token="x")
        for result in (latest, single["snapshot_data"]):
            self.assertNotIn("inventoryObservation", result["nodes"][0])
            self.assertNotIn("linkObservation", result["links"][0])

    async def test_identity_edit_passes_actor_without_owner_change(self):
        self.db.get_ipam_entry.return_value = {"id": 7, "network": "192.0.2.5"}
        self.db.update_ipam_entry.return_value = True
        await self.env["update_ipam_entry"](7, IPAMEntryUpdate(network="192.0.2.6"),
                                             session_token="x")
        kwargs = self.db.update_ipam_entry.call_args.kwargs
        self.assertEqual(kwargs["actor"], {"id": 3, "name": "Actor", "email": "actor@example.test"})
        self.assertNotIn("owner_analyst_id", kwargs)

    async def test_bulk_identity_edit_passes_actor(self):
        self.db.get_ipam_entry.return_value = {"id": 7}
        self.db.update_ipam_entry.return_value = True
        request = IPAMBulkUpdateRequest(updates=[{
            "id": 7, "changes": {"mac_address": "02:00:00:00:00:01"}}])
        result = await self.env["bulk_update_ipam_entries"](request, session_token="x")
        self.assertEqual(result["success"], [7])
        self.assertEqual(self.db.update_ipam_entry.call_args.kwargs["actor"]["id"], 3)

    async def test_location_rename_passes_actor(self):
        self.db.update_ipam_location.return_value = True
        self.db.get_ipam_location.return_value = {"id": 7, "name": "New"}
        updates = SimpleNamespace(model_dump=lambda **kwargs: {"name": "New"})
        await self.env["update_ipam_location"](7, updates, session_token="x")
        self.assertEqual(self.db.update_ipam_location.call_args.kwargs["actor"]["id"], 3)

    async def test_layer_revalidates_current_version(self):
        first = self.db.get_all_ipam_entries_basic.return_value
        self.db.get_all_ipam_entries_basic.side_effect = [
            first, [dict(first[0], topology_inventory_version="101")]]
        self.env["build_layered_topology"] = lambda *args: {"nodes": [{
            "kind": "ipam_entry", "network": "192.0.2.5", "ipam_entry_ids": [7]}]}
        result = await self.env["get_ipam_topology_layer"]("l1", session_token="x")
        self.assertNotIn("inventoryObservation", result["nodes"][0])
        self.db.get_all_ipam_entries_basic.assert_called_with(global_only=True)
        self.db.get_physical_links.assert_called_with(active_only=True, global_only=True)
        self.db.get_all_device_interfaces.assert_called_with(global_only=True)
