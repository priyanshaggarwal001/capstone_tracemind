import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

service_path = Path(__file__).resolve().parents[2] / "services" / "detection" / "app" / "main.py"
spec = importlib.util.spec_from_file_location("detection_service_main", service_path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
client = TestClient(module.app)


def test_detection_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
