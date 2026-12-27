from fastapi.testclient import TestClient
from t_forticheck.api import app

client = TestClient(app)


def test_health_is_read_only() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["mode"] == "read-only"


def test_broad_rule_is_reported() -> None:
    response = client.post("/api/v1/analyze", json={
        "rules": [{
            "vendor": "fortigate", "device_id": "fw-01", "tenant_id": "tenant-a",
            "policy_id": "10", "sources": ["all"], "destinations": ["10.0.0.0/8"],
            "services": ["HTTPS"], "action": "accept"
        }]
    })
    assert response.status_code == 200
    assert response.json()["rules_analyzed"] == 1
    assert response.json()["findings"][0]["analyzer"] == "broad_rule"


def test_apply_change_is_not_exposed() -> None:
    response = client.get("/api/v1/capabilities")
    assert response.json()["configuration_writes"] is False
