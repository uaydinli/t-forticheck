import pytest
from fastapi.testclient import TestClient

from t_forticheck.api import app, require_api_key

app.dependency_overrides[require_api_key] = lambda: None
client = TestClient(app)
AUTH_HEADERS = {"X-API-Key": "test-api-key"}


def test_health_read_only_and_public() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["mode"] == "read-only"


def test_protected_endpoints_fail_closed_without_server_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app.dependency_overrides.pop(require_api_key, None)
    monkeypatch.delenv("T_FORTICHECK_API_KEY", raising=False)
    try:
        response = client.get("/api/v1/capabilities")
        assert response.status_code == 503
        assert response.json()["detail"] == "API authentication is not configured"
    finally:
        app.dependency_overrides[require_api_key] = lambda: None


def test_protected_endpoint_rejects_invalid_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app.dependency_overrides.pop(require_api_key, None)
    monkeypatch.setenv("T_FORTICHECK_API_KEY", "expected-secret")
    try:
        assert client.get("/api/v1/capabilities").status_code == 401
        response = client.get(
            "/api/v1/capabilities", headers={"X-API-Key": "expected-secret"}
        )
        assert response.status_code == 200
    finally:
        app.dependency_overrides[require_api_key] = lambda: None


def test_broad_allow_detected() -> None:
    response = client.post("/api/v1/analyze", headers=AUTH_HEADERS, json={"rules": [{
        "vendor": "fortigate", "device_id": "fw01", "tenant_id": "tenant-a",
        "policy_id": "10", "sources": ["all"], "destinations": ["10.0.0.0/8"],
        "services": ["HTTPS"], "action": "accept",
    }]})
    assert response.status_code == 200
    assert response.json()["findings"][0]["severity"] == "high"


def test_write_capability_disabled() -> None:
    response = client.get("/api/v1/capabilities", headers=AUTH_HEADERS)
    assert response.json()["configuration_writes"] is False


def test_disabled_rule_not_flagged() -> None:
    response = client.post("/api/v1/analyze", headers=AUTH_HEADERS, json={"rules": [{
        "vendor": "fortigate", "device_id": "fw01", "tenant_id": "tenant-a",
        "policy_id": "20", "sources": ["all"], "destinations": ["all"],
        "action": "accept", "enabled": False,
    }]})
    assert response.json()["findings"] == []


def test_rag_endpoint_validates_query() -> None:
    response = client.post(
        "/api/v1/rag/search", headers=AUTH_HEADERS,
        json={"query": "FortiGate object parser"},
    )
    assert response.status_code in {200, 503}


def test_shadowing_analyzer_exposed_by_api() -> None:
    response = client.post("/api/v1/analyze", headers=AUTH_HEADERS, json={
        "objects": [
            {
                "device_id": "fw01", "tenant_id": "tenant-a", "object_type": "address",
                "name": "WIDE", "attributes": {"subnet": ["10.0.0.0", "255.0.0.0"]},
            },
            {
                "device_id": "fw01", "tenant_id": "tenant-a", "object_type": "address",
                "name": "HOST", "attributes": {"subnet": ["10.1.2.3", "255.255.255.255"]},
            },
        ],
        "rules": [
            {
                "vendor": "fortigate", "device_id": "fw01", "tenant_id": "tenant-a",
                "policy_id": "100", "position": 1, "source_zones": ["lan"],
                "destination_zones": ["wan"], "sources": ["WIDE"], "destinations": ["all"],
                "services": ["HTTPS"], "action": "accept",
            },
            {
                "vendor": "fortigate", "device_id": "fw01", "tenant_id": "tenant-a",
                "policy_id": "200", "position": 2, "source_zones": ["lan"],
                "destination_zones": ["wan"], "sources": ["HOST"], "destinations": ["all"],
                "services": ["HTTPS"], "action": "accept",
            },
        ],
    })
    assert response.status_code == 200
    findings = response.json()["findings"]
    assert any(item["analyzer"] == "policy_shadowing" for item in findings)


def test_vip_exposure_analyzer_exposed_by_api() -> None:
    response = client.post("/api/v1/analyze", headers=AUTH_HEADERS, json={
        "objects": [{
            "device_id": "fw01", "tenant_id": "tenant-a", "vdom": "root",
            "object_type": "virtual_ip", "name": "VIP-WEB",
            "attributes": {"extip": ["203.0.113.10"], "mappedip": ["10.10.10.10"]},
        }],
        "rules": [{
            "vendor": "fortigate", "device_id": "fw01", "tenant_id": "tenant-a",
            "policy_id": "10", "sources": ["all"], "destinations": ["VIP-WEB"],
            "services": ["HTTPS"], "action": "accept",
        }],
    })
    assert response.status_code == 200
    assert any(
        item["analyzer"] == "vip_exposure"
        for item in response.json()["findings"]
    )


def test_nat_inventory_analyzer_exposed_by_api() -> None:
    response = client.post("/api/v1/analyze", headers=AUTH_HEADERS, json={
        "objects": [{
            "device_id": "fw01", "tenant_id": "tenant-a", "object_type": "ip_pool",
            "name": "POOL-BAD",
            "attributes": {"startip": ["198.51.100.20"], "endip": ["198.51.100.10"]},
        }],
    })
    assert response.status_code == 200
    assert any(
        item["analyzer"] == "nat_inventory"
        for item in response.json()["findings"]
    )
