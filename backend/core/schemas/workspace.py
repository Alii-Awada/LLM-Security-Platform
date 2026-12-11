from __future__ import annotations

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

_SLUG = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


class WorkspaceCreate(BaseModel):
    model_config = {"extra": "forbid"}

    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(min_length=1, max_length=200)

    @field_validator("slug")
    @classmethod
    def _slug_format(cls, v: str) -> str:
        if not _SLUG.match(v):
            raise ValueError("slug must be lowercase alphanumeric with single hyphens (e.g. 'acme-corp')")
        return v


class WorkspaceRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime
