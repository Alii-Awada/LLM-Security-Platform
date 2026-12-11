"""API-key authentication and role-based access control for the REST API.

Keys are configured out-of-band via the REDTEAM_API_KEYS environment variable
(or REDTEAM_API_KEYS_FILE pointing at a file with the same format), never in
source code or accepted through request bodies: "<key>:<role>,<key>:<role>,...".

Supported roles:
  viewer - read-only: list/inspect cases, reports and scan job status
  admin  - viewer + can start new scans (the platform's actual "testing control")

If no keys are configured, a single admin key is generated at process startup
and printed once to stderr. This keeps local/dev use frictionless without ever
defaulting to "no auth" - the platform must not expose testing controls to
unauthenticated callers (see ROLE.pdf section 9 / 11).
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, HTTPException, Security
from fastapi.security import APIKeyHeader

from ..core.services.audit import log_event

ROLES = ("viewer", "admin")
ROLE_RANK = {"viewer": 0, "admin": 1}  # admin implies viewer-level read access

_header = APIKeyHeader(name="X-API-Key", auto_error=False)


@dataclass(frozen=True)
class Principal:
    role: str
    fingerprint: str  # short, non-reversible id for audit logs - never the key itself


def fingerprint(key: str) -> str:
    import hashlib
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def _parse_keys(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        key, _, role = entry.rpartition(":")
        if not key or role not in ROLES:
            raise ValueError(f"malformed REDTEAM_API_KEYS entry {entry!r} (expected '<key>:admin' or '<key>:viewer')")
        out[key] = role
    return out


def load_keys_from_env() -> dict[str, str]:
    raw = os.environ.get("REDTEAM_API_KEYS", "")
    path = os.environ.get("REDTEAM_API_KEYS_FILE")
    if path:
        raw = ",".join(p for p in (raw, Path(path).read_text(encoding="utf-8")) if p.strip())
    return _parse_keys(raw) if raw.strip() else {}


class KeyStore:
    """Holds the active API keys for one server process (not shared/distributed)."""

    def __init__(self, keys: dict[str, str] | None = None):
        self._keys = dict(keys) if keys is not None else load_keys_from_env()
        self.generated_key: str | None = None
        if not self._keys:
            self.generated_key = secrets.token_urlsafe(32)
            self._keys = {self.generated_key: "admin"}

    def resolve(self, key: str | None) -> Principal | None:
        if not key:
            return None
        for candidate, role in self._keys.items():
            if secrets.compare_digest(candidate, key):
                return Principal(role=role, fingerprint=fingerprint(key))
        return None


def get_key_store() -> KeyStore:
    # Always overridden per-app in create_app() via app.dependency_overrides,
    # so every server instance (and every test client) gets its own keys.
    raise RuntimeError("KeyStore dependency not wired - this route must be mounted via create_app()")


def require_role(*allowed: str, action: str):
    """FastAPI dependency factory: 401 if no/invalid key, 403 if role insufficient.

    Every call - allowed or denied - is written to the audit log.
    """
    min_rank = min(ROLE_RANK[r] for r in allowed)

    def _dep(api_key: str | None = Security(_header), store: KeyStore = Depends(get_key_store)) -> Principal:
        principal = store.resolve(api_key)
        if principal is None:
            log_event(actor="anonymous", role="-", action=action, outcome="denied_no_key")
            raise HTTPException(401, "missing or invalid API key (send X-API-Key)")
        if ROLE_RANK[principal.role] < min_rank:
            log_event(actor=principal.fingerprint, role=principal.role, action=action, outcome="denied_role")
            raise HTTPException(403, f"role '{principal.role}' cannot access this endpoint")
        log_event(actor=principal.fingerprint, role=principal.role, action=action, outcome="allowed")
        return principal

    return _dep
