import os
import sys
from pathlib import Path

os.environ["TRACEMIND_SEED_DEMO"] = "true"
os.environ["TRACEMIND_DB"] = str(Path(__file__).resolve().parents[1] / "test-tracemind.db")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "services" / "gateway"))

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_gateway_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_dashboard_and_incidents():
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json()["openIncidents"] >= 1

    incidents = client.get("/api/incidents")
    assert incidents.status_code == 200
    assert any(incident["id"] == "TM-2847" for incident in incidents.json())


def test_incident_chat_is_contextual():
    response = client.post("/api/chat", json={"message": "What is the root cause?", "incidentId": "TM-2847"})
    assert response.status_code == 200
    assert "database pool" in response.json()["message"].lower()


def test_incident_status_update():
    response = client.patch("/api/incidents/TM-2847/status", json={"status": "RESOLVED"})
    assert response.status_code == 200
    assert response.json()["status"] == "RESOLVED"


def test_dynamic_ingestion_and_creation():
    incident = client.post("/api/incidents", json={
        "id": "TM-DYNAMIC", "title": "New dynamic incident", "severity": "HIGH",
        "status": "OPEN", "service": "orders-api", "summary": "A new incident arrived through the API",
    })
    assert incident.status_code == 201

    threat = client.post("/api/security/threats", json={
        "id": "THR-DYNAMIC", "type": "traffic_spike", "severity": "HIGH",
        "sourceIp": "10.0.0.99", "service": "orders-api",
    })
    assert threat.status_code == 201

    span = client.post("/api/telemetry/spans", json={
        "traceId": "dynamic-trace", "service": "orders-api", "operation": "POST /orders",
        "durationMs": 640, "status": "error",
    })
    assert span.status_code == 201

    assert any(item["id"] == "TM-DYNAMIC" for item in client.get("/api/incidents").json())
    assert any(item["id"] == "THR-DYNAMIC" for item in client.get("/api/security/threats").json())
    assert any(item["traceId"] == "dynamic-trace" for item in client.get("/api/telemetry/spans").json())
