from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, model_validator

from ..models.enums import FindingStatus, Severity, TargetOutcome


class FindingRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID
    title: str
    severity: Severity
    status: FindingStatus
    fingerprint: str
    remediation_guidance: str
    owner_user_id: uuid.UUID | None
    risk_acceptance_reason: str | None
    risk_acceptance_approver_id: uuid.UUID | None
    risk_acceptance_expiry: datetime | None
    created_at: datetime
    updated_at: datetime


class FindingTransition(BaseModel):
    """Input to transition_finding(). Mirrors the DB CHECK constraint client-side
    so a bad risk-acceptance request gets a clear 422, not a raw IntegrityError."""
    model_config = {"extra": "forbid"}

    new_status: FindingStatus
    reason: str | None = None
    approver_user_id: uuid.UUID | None = None
    expiry: datetime | None = None

    @model_validator(mode="after")
    def _risk_accepted_requires_fields(self) -> "FindingTransition":
        if self.new_status == FindingStatus.RISK_ACCEPTED:
            missing = [n for n, v in (("reason", self.reason), ("approver_user_id", self.approver_user_id),
                                      ("expiry", self.expiry)) if v is None]
            if missing:
                raise ValueError(f"risk_accepted requires {', '.join(missing)}")
        return self


class RetestRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    finding_id: uuid.UUID
    test_run_id: uuid.UUID
    verified_outcome: TargetOutcome
    created_at: datetime
