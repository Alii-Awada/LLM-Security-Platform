"""Unit tests for the API-key/RBAC layer itself (backend.api.auth)."""
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from backend.api.auth import KeyStore, get_key_store, require_role


def _app_with(store: KeyStore) -> TestClient:
    app = FastAPI()
    app.dependency_overrides[get_key_store] = lambda: store

    @app.get("/admin-only", dependencies=[Depends(require_role("admin", action="t"))])
    def admin_only():
        return {"ok": True}

    @app.get("/any-role", dependencies=[Depends(require_role("admin", "viewer", action="t"))])
    def any_role():
        return {"ok": True}

    return TestClient(app)


def test_keystore_generates_a_key_when_none_configured(monkeypatch):
    monkeypatch.delenv("REDTEAM_API_KEYS", raising=False)
    monkeypatch.delenv("REDTEAM_API_KEYS_FILE", raising=False)
    store = KeyStore()
    assert store.generated_key is not None
    principal = store.resolve(store.generated_key)
    assert principal is not None and principal.role == "admin"


def test_keystore_rejects_malformed_entries():
    from backend.api.auth import _parse_keys
    with pytest.raises(ValueError):
        _parse_keys("onlyakey-no-role")


def test_viewer_cannot_reach_admin_route():
    store = KeyStore({"vkey": "viewer", "akey": "admin"})
    c = _app_with(store)
    assert c.get("/admin-only", headers={"X-API-Key": "vkey"}).status_code == 403
    assert c.get("/admin-only", headers={"X-API-Key": "akey"}).status_code == 200
    assert c.get("/any-role", headers={"X-API-Key": "vkey"}).status_code == 200


def test_wrong_key_is_rejected_not_matched_by_prefix():
    store = KeyStore({"abcdefg": "admin"})
    c = _app_with(store)
    assert c.get("/admin-only", headers={"X-API-Key": "abcdef"}).status_code == 401
    assert c.get("/admin-only").status_code == 401
