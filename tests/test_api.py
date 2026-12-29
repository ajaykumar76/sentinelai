import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

import app.main as main

client = TestClient(main.app)


def test_home_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "SentinelAI"
    assert response.json()["status"] == "running"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_detection_endpoint_returns_alerts(monkeypatch):
    events = [
        {
            "event_id": 4688,
            "record_id": 123,
            "time_created": "2026-12-29T16:00:00Z",
            "computer": "TEST-PC",
            "user_name": "testuser",
            "process_name": r"C:\Users\testuser\AppData\Local\Temp\sample.exe",
            "process_id": "1234",
            "parent_process_name": "explorer.exe",
            "command_line": "",
        }
    ]

    monkeypatch.setattr(
        main,
        "collect_security_events",
        lambda **kwargs: events,
    )

    response = client.post("/api/v1/detect", json={"hours": 1})

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "completed"
    assert data["events_collected"] == 1
    assert data["process_events_analyzed"] == 1
    assert data["alerts_generated"] == 1
    assert data["alerts"][0]["findings"][0]["rule_id"] == "PROC-001"
    assert data["automated_response"] is False


def test_detection_endpoint_returns_zero_alerts(monkeypatch):
    monkeypatch.setattr(
        main,
        "collect_security_events",
        lambda **kwargs: [
            {
                "event_id": 4688,
                "process_name": r"C:\Windows\System32\notepad.exe",
                "command_line": "",
            }
        ],
    )

    response = client.post("/api/v1/detect", json={})

    assert response.status_code == 200
    assert response.json()["alerts_generated"] == 0
    assert response.json()["alerts"] == []


def test_detection_endpoint_handles_collection_failure(monkeypatch):
    def fail_collection(**kwargs):
        raise RuntimeError("Simulated collection failure")

    monkeypatch.setattr(
        main,
        "collect_security_events",
        fail_collection,
    )

    response = client.post("/api/v1/detect", json={})

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Windows Security event collection failed."
    )


def test_detection_endpoint_rejects_invalid_hours():
    response = client.post(
        "/api/v1/detect",
        json={"hours": 500},
    )

    assert response.status_code == 422


def test_detection_endpoint_rejects_invalid_event_limit():
    response = client.post(
        "/api/v1/detect",
        json={"max_events": 5000},
    )

    assert response.status_code == 422


def test_detection_endpoint_rejects_unknown_fields():
    response = client.post(
        "/api/v1/detect",
        json={"hours": 1, "unexpected": True},
    )

    assert response.status_code == 422


def test_detection_endpoint_handles_invalid_collector_data(monkeypatch):
    def invalid_collection(**kwargs):
        raise ValueError("Invalid collector output")

    monkeypatch.setattr(
        main,
        "collect_security_events",
        invalid_collection,
    )

    response = client.post("/api/v1/detect", json={})

    assert response.status_code == 502
