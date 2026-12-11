import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from backend.core.models.enums import AdapterType, FindingStatus
from backend.core.schemas.finding import FindingTransition
from backend.core.schemas.probe import ProbeSuiteCreate
from backend.core.schemas.target import TargetCreate
from backend.core.schemas.user import UserCreate
from backend.core.schemas.workspace import WorkspaceCreate


def test_workspace_slug_accepts_valid_and_rejects_invalid():
    WorkspaceCreate(name="Acme", slug="acme-corp")
    for bad in ("Acme Corp", "acme_corp", "-acme", "acme-", "ACME"):
        with pytest.raises(ValidationError):
            WorkspaceCreate(name="Acme", slug=bad)


def test_target_create_rejects_unknown_fields_like_api_key():
    TargetCreate(name="Staging", adapter_type=AdapterType.MOCK)
    with pytest.raises(ValidationError):
        TargetCreate(name="Staging", adapter_type=AdapterType.MOCK, api_key="sk-leaked")


def test_target_create_bounds_limits():
    with pytest.raises(ValidationError):
        TargetCreate(name="x", adapter_type=AdapterType.MOCK, limit_concurrency=0)
    with pytest.raises(ValidationError):
        TargetCreate(name="x", adapter_type=AdapterType.MOCK, limit_concurrency=100)
    with pytest.raises(ValidationError):
        TargetCreate(name="x", adapter_type=AdapterType.MOCK, limit_timeout_s=0)


def test_user_create_requires_valid_email_and_long_password():
    UserCreate(email="a@example.com", password="x" * 12)
    with pytest.raises(ValidationError):
        UserCreate(email="not-an-email", password="x" * 12)
    with pytest.raises(ValidationError):
        UserCreate(email="a@example.com", password="short")


def test_probe_suite_create_requires_at_least_one_probe():
    ProbeSuiteCreate(name="Default", probe_ids=[uuid.uuid4()])
    with pytest.raises(ValidationError):
        ProbeSuiteCreate(name="Empty", probe_ids=[])


def test_finding_transition_risk_accepted_requires_all_three_fields():
    with pytest.raises(ValidationError):
        FindingTransition(new_status=FindingStatus.RISK_ACCEPTED)
    with pytest.raises(ValidationError):
        FindingTransition(new_status=FindingStatus.RISK_ACCEPTED, reason="low impact")
    FindingTransition(new_status=FindingStatus.RISK_ACCEPTED, reason="low impact", approver_user_id=uuid.uuid4(),
                      expiry=datetime.now(timezone.utc) + timedelta(days=30))


def test_finding_transition_other_statuses_need_no_extra_fields():
    FindingTransition(new_status=FindingStatus.FALSE_POSITIVE)
    FindingTransition(new_status=FindingStatus.VERIFIED_FIXED)
