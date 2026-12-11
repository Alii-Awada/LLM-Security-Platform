from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from ..models.enums import AdapterType


class TargetCreate(BaseModel):
    model_config = {"extra": "forbid"}  # no raw secret can be smuggled in under another field name

    name: str = Field(min_length=1, max_length=200)
    adapter_type: AdapterType
    endpoint: str | None = Field(default=None, max_length=500)
    model: str | None = Field(default=None, max_length=200)
    system_prompt_ref: str | None = None

    authorization_owner: str | None = Field(default=None, max_length=200)
    authorization_scope: str | None = None
    authorization_expiry: datetime | None = None
    authorization_evidence_link: str | None = Field(default=None, max_length=500)

    limit_rps: float = Field(default=0.0, ge=0, le=100)
    limit_tokens: int | None = Field(default=None, ge=1)
    limit_timeout_s: float = Field(default=120.0, ge=1, le=600)
    limit_concurrency: int = Field(default=4, ge=1, le=32)

    credential_ref: str | None = Field(default=None, max_length=200)


class TargetRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID
    name: str
    adapter_type: AdapterType
    endpoint: str | None
    model: str | None
    authorization_owner: str | None
    authorization_scope: str | None
    authorization_expiry: datetime | None
    authorization_evidence_link: str | None
    limit_rps: float
    limit_tokens: int | None
    limit_timeout_s: float
    limit_concurrency: int
    credential_ref: str | None
    created_at: datetime
    updated_at: datetime
