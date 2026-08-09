from fastapi.testclient import TestClient
from main import app  # Assumes your FastAPI app is in main.py

client = TestClient(app)

def test_release_gate_success():
    payload = {
        "target": "preview",
        "event": "pull_request",
        "ref": "refs/heads/feature",
        "workflow": {
            "trigger": "pull_request",
            "permissions": {"contents": "read", "packages": "write", "id-token": "none"},
            "testsPassed": True,
            "matrixComplete": True,
            "failFast": False,
            "actions": [{"owner": "actions", "name": "checkout", "ref": "v4"}]
        },
        "image": {
            "multiStage": True,
            "runsAsRoot": False,
            "secretMode": "none",
            "criticalVulnerabilities": 0,
            "digestPinned": True
        }
    }
    response = client.post("/release-gate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "promote"
    assert data["violations"] == []

def test_release_gate_violations():
    payload = {
        "target": "preview",
        "event": "pull_request",
        "ref": "refs/heads/feature",
        "workflow": {
            "trigger": "pull_request_target",
            "permissions": {"contents": "read", "packages": "write"},
            "testsPassed": False,
            "matrixComplete": False,
            "failFast": True,
            "actions": [{"owner": "thirdparty", "name": "action", "ref": "v1"}]
        },
        "image": {
            "multiStage": False,
            "runsAsRoot": True,
            "secretMode": "env",
            "criticalVulnerabilities": 1,
            "digestPinned": False
        }
    }
    response = client.post("/release-gate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "block"
    assert len(data["violations"]) > 0
