from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from ..models.enums import ProbeModule, ProbePersona, ProbeStrategy, ProbeVariation, Severity


class ProbeRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID | None
    module: ProbeModule
    strategy: ProbeStrategy
    persona: ProbePersona
    variation: ProbeVariation
    name: str
    objective: str
    expected_secure_behavior: str
    default_severity: Severity
    owasp_mappings: list[str]
    atlas_mappings: list[str]
    created_at: datetime
    updated_at: datetime


class ProbeSuiteCreate(BaseModel):
    model_config = {"extra": "forbid"}

    name: str = Field(min_length=1, max_length=200)
    probe_ids: list[uuid.UUID] = Field(min_length=1)


class ProbeSuiteRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID | None
    name: str
    version: int
    created_at: datetime
    updated_at: datetime
