"""Synthetic, isolated router tests; no database or provider is contacted."""
import json
import pathlib
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from attack_map_suggestions import build_attack_map_suggestions_router  # noqa: E402


@pytest.fixture
def setup():
    case = {
        "id": 42, "iocs": {"ip_addresses": ["192.0.2.1", "192.0.2.1", "not-an-ip"]},
        "description": "Synthetic case", "affected_systems": "host.example; 192.0.2.1",
        "initial_findings": "A test event was recorded.",
        "actions_taken": None, "recommendations": None,
    }
    db = MagicMock()
    conn = db.get_connection.return_value
    cursor = conn.cursor.return_value
    cursor.fetchone.return_value = case
    cursor.fetchall.return_value = [{
        "id": 7, "network": "192.0.2.1", "network_location": "test",
        "system_name": "host.example", "device_type": "server",
    }]
    ai = MagicMock()
    ai.health_check = AsyncMock(return_value={"status": "connected", "provider_config": {"default_model": "test"}})
    ai.chat = AsyncMock(return_value={"message": {"content": json.dumps({
        "candidate_ids": ["candidate-1"], "gaps": [
            {"kind": "timeline", "citations": ["initial_findings"]}]
    })}})
    rate = MagicMock()
    user = object()

    def auth():
        return user

    def model(requested, health):
        return requested or health["provider_config"]["default_model"]

    app = FastAPI()
    app.include_router(build_attack_map_suggestions_router(db, auth, ai, rate, model))
    return TestClient(app), db, ai, rate, user, app, auth


def test_candidates_are_exact_cited_and_read_only(setup):
    client, db, ai, rate, *_ = setup
    result = client.get("/api/investigations/42/attack-map/candidates")
    assert result.status_code == 200
    data = result.json()
    assert [c["value"] for c in data["candidates"]] == ["192.0.2.1", "host.example"]
    first = data["candidates"][0]
    assert first["citations"] == ["iocs.ip_addresses[0]", "iocs.ip_addresses[1]", "affected_systems"]
    assert first["ipam_matches"][0]["id"] == 7
    assert first["ipam_matches"][0]["citation"] == "ipam_entries[7]"
    assert data["connections"] == []
    assert not data["truncated"]
    calls = db.get_connection.return_value.cursor.return_value.execute.call_args_list
    assert all(call.args[0].lstrip().startswith("SELECT") for call in calls)
    assert "network = ANY" in calls[1].args[0]
    assert calls[1].args[1][0] == ["192.0.2.1"]
    db.get_connection.return_value.commit.assert_not_called()
    ai.chat.assert_not_called()
    rate.assert_not_called()


def test_non_ip_iocs_are_offered_without_creating_network_edges(setup):
    client, db, *_ = setup
    cursor = db.get_connection.return_value.cursor.return_value
    cursor.fetchone.return_value = {"id": 42, "iocs": {
        "domains": ["evil.example"], "urls": ["https://evil.example/x"],
        "email_addresses": ["user@example.test"], "file_hashes": ["abc123"], "other": ["custom"],
    }}
    response = client.get("/api/investigations/42/attack-map/candidates")
    assert response.status_code == 200
    data = response.json()
    assert [candidate["kind"] for candidate in data["candidates"]] == ["domain", "url", "email", "hash", "indicator"]
    assert data["connections"] == []


def test_auth_missing_case_and_outages_are_explicit(setup):
    client, db, _, _, _, app, auth = setup
    app.dependency_overrides[auth] = lambda: (_ for _ in ()).throw(HTTPException(401, "Not authenticated"))
    assert client.get("/api/investigations/42/attack-map/candidates").status_code == 401
    db.get_connection.assert_not_called()
    app.dependency_overrides.clear()
    cursor = db.get_connection.return_value.cursor.return_value
    cursor.fetchone.return_value = None
    assert client.get("/api/investigations/42/attack-map/candidates").status_code == 404
    cursor.execute.side_effect = RuntimeError("offline")
    assert client.get("/api/investigations/42/attack-map/candidates").status_code == 503


def test_ipam_failure_is_not_an_empty_match(setup):
    client, db, *_ = setup
    db.get_connection.return_value.cursor.return_value.execute.side_effect = [None, RuntimeError("offline")]
    response = client.get("/api/investigations/42/attack-map/candidates")
    assert response.status_code == 503
    assert response.json()["detail"] == "IPAM data is unavailable."


def test_no_ips_skips_inventory_and_ambiguous_ipam_is_not_collapsed(setup):
    client, db, *_ = setup
    cursor = db.get_connection.return_value.cursor.return_value
    cursor.fetchone.return_value = {"id": 42, "affected_systems": "host.example"}
    result = client.get("/api/investigations/42/attack-map/candidates").json()
    assert result["candidates"][0]["ipam_matches"] == []
    assert cursor.execute.call_count == 1
    cursor.fetchone.return_value = {"id": 42, "iocs": {"ip_addresses": ["192.0.2.1"]}}
    cursor.fetchall.return_value = [
        {"id": 1, "network": "192.0.2.1"},
        {"id": 2, "network": "192.0.2.1"},
    ]
    result = client.get("/api/investigations/42/attack-map/candidates").json()
    assert [row["id"] for row in result["candidates"][0]["ipam_matches"]] == [1, 2]


def test_ai_is_opt_in_rate_limited_cited_and_cannot_create_links(setup):
    client, db, ai, rate, user, *_ = setup
    response = client.post("/api/investigations/42/attack-map/ai-suggestions", json={})
    assert response.status_code == 200
    result = response.json()
    assert result["review_required"] is True
    assert result["draft"]["connections"] == []
    assert result["draft"]["candidates"][0]["value"] == "192.0.2.1"
    assert result["gaps"][0]["citations"] == ["initial_findings"]
    assert result["model"] == "test"
    assert ai.chat.call_args.kwargs["tools"] is None
    assert "ipam_matches" not in ai.chat.call_args.kwargs["messages"][1]["content"]
    rate.assert_called_once_with(user)
    db.get_connection.return_value.commit.assert_not_called()


def test_ai_can_reference_case_findings(setup):
    client, db, ai, *_ = setup
    db.get_connection.return_value.cursor.return_value.fetchone.return_value = {
        "id": 42, "initial_findings": "Event observed.",
        "findings": [{"id": 9, "comment": "Reviewed event."}],
    }
    ai.chat.return_value = {"message": {"content": json.dumps({
        "candidate_ids": [], "gaps": [{"kind": "provenance", "citations": ["finding:9"]}],
    })}}
    response = client.post("/api/investigations/42/attack-map/ai-suggestions", json={})
    assert response.status_code == 200
    assert response.json()["gaps"][0]["citations"] == ["finding:9"]
    assert any(item["id"] == "finding:9" for item in response.json()["evidence"])


@pytest.mark.parametrize("content", [
    "", "not JSON", '{"candidate_ids":["invented"],"gaps":[]}',
    '{"candidate_ids":[],"gaps":[{"kind":"timeline","citations":["invented"]}]}',
    '{"candidate_ids":[],"gaps":[],"connections":[{"from":"a","to":"b"}]}',
    '{"candidate_ids":[],"gaps":[{"kind":"invented","citations":["description"]}]}',
    '{"candidate_ids":[{}],"gaps":[]}',
])
def test_bad_ai_output_fails_closed(setup, content):
    client, _, ai, *_ = setup
    ai.chat.return_value = {"message": {"content": content}}
    assert client.post("/api/investigations/42/attack-map/ai-suggestions", json={}).status_code == 502


def test_unavailable_ai_and_rate_limit_are_explicit(setup):
    client, _, ai, rate, *_ = setup
    ai.health_check.return_value = {"status": "disconnected"}
    assert client.post("/api/investigations/42/attack-map/ai-suggestions", json={}).status_code == 503
    ai.chat.assert_not_called()
    rate.side_effect = HTTPException(429, "Rate limited")
    assert client.post("/api/investigations/42/attack-map/ai-suggestions", json={}).status_code == 429


def test_ai_transport_failure_and_no_evidence(setup):
    client, db, ai, *_ = setup
    ai.chat.side_effect = RuntimeError("provider failed")
    assert client.post("/api/investigations/42/attack-map/ai-suggestions", json={}).status_code == 503
    db.get_connection.return_value.cursor.return_value.fetchone.return_value = {"id": 42}
    assert client.post("/api/investigations/42/attack-map/ai-suggestions", json={}).status_code == 422


def test_limits_and_malformed_iocs(setup):
    client, db, *_ = setup
    cursor = db.get_connection.return_value.cursor.return_value
    cursor.fetchone.return_value = {"id": 42, "iocs": {"ip_addresses": [
        f"192.0.2.{i}" for i in range(1, 150)
    ]}, "description": "a" * 5000}
    data = client.get("/api/investigations/42/attack-map/candidates").json()
    assert len(data["candidates"]) == 100
    assert len(next(e for e in data["evidence"] if e["id"] == "description")["text"]) == 4000
    assert data["truncated"]
    cursor.fetchone.return_value = {"id": 42, "iocs": "{bad"}
    assert client.get("/api/investigations/42/attack-map/candidates").status_code == 503
