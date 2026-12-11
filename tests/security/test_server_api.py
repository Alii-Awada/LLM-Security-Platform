"""The API must never expose testing controls to unauthenticated callers,
and must not let one caller read another report/path outside reports_dir."""
import time

import pytest


@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from backend.api.main import create_app
    monkeypatch.setenv("REDTEAM_API_KEYS", "admin-key:admin,viewer-key:viewer")
    return TestClient(create_app(str(tmp_path)))


def test_unauthenticated_requests_are_rejected(client):
    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/reports").status_code == 401
    assert client.post("/api/scans", json={"target": {"type": "mock"}}).status_code == 401


def test_viewer_cannot_start_scans(client):
    r = client.post("/api/scans", json={"target": {"type": "mock"}}, headers={"X-API-Key": "viewer-key"})
    assert r.status_code == 403


def test_path_traversal_on_report_file_is_blocked(client):
    r = client.get("/reports/..%2F..%2Fetc%2Fpasswd", headers={"X-API-Key": "viewer-key"})
    assert r.status_code == 404


def test_full_scan_lifecycle_requires_admin_key(client):
    assert len(client.get("/api/cases", headers={"X-API-Key": "admin-key"}).json()) > 40
    job = client.post("/api/scans", json={"target": {"type": "mock", "profile": "hardened"},
                                          "scan": {"categories": ["jailbreak"]}},
                      headers={"X-API-Key": "admin-key"}).json()
    for _ in range(100):
        st = client.get(f"/api/scans/{job['id']}", headers={"X-API-Key": "admin-key"}).json()
        if st["status"] != "running":
            break
        time.sleep(0.05)
    assert st["status"] == "finished", st
    assert client.get(st["html"], headers={"X-API-Key": "admin-key"}).status_code == 200
    assert client.get("/").status_code == 200  # public shell, no embedded data
    assert client.get("/healthz").status_code == 200
