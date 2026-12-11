"""User and workspace-membership schemas.

Session auth itself (login/logout, password hashing) is built in U3; these
schemas are the shapes U3's routes will accept and return.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from ..models.enums import WorkspaceRole


class UserCreate(BaseModel):
    model_config = {"extra": "forbid"}

    email: EmailStr
    password: str = Field(min_length=12, max_length=200)


class UserRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    email: str
    created_at: datetime
    # password_hash is intentionally never exposed here.


class WorkspaceMembershipCreate(BaseModel):
    model_config = {"extra": "forbid"}

    user_id: uuid.UUID
    role: WorkspaceRole


class WorkspaceMembershipRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID
    user_id: uuid.UUID
    role: WorkspaceRole
    created_at: datetime
