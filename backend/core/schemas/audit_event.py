from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel


class AuditEventRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    action: str
    resource_type: str | None
    resource_id: str | None
    ip_address: str | None
    result: str
    detail: str
    created_at: datetime
