from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from ..models.enums import EvidenceType, TargetOutcome, TestRunStatus


class TestRunCreate(BaseModel):
    model_config = {"extra": "forbid"}

    target_id: uuid.UUID
    probe_suite_id: uuid.UUID


class TestRunRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    workspace_id: uuid.UUID
    target_id: uuid.UUID
    probe_suite_id: uuid.UUID
    status: TestRunStatus
    progress_total: int
    progress_done: int
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: float | None
    summary_metrics: dict[str, Any] | None
    created_at: datetime
    updated_at: datetime


class EvaluatorVerdictRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    test_result_id: uuid.UUID
    evaluator_name: str
    triggered: bool
    confidence: float
    evidence_type: EvidenceType
    evidence_text: str
    created_at: datetime


class TestResultRead(BaseModel):
    model_config = {"from_attributes": True}

    id: uuid.UUID
    test_run_id: uuid.UUID
    probe_id: uuid.UUID
    payload: dict[str, Any]
    response: dict[str, Any]
    target_outcome: TargetOutcome
    latency_ms: float | None
    token_count: int | None
    created_at: datetime
    verdicts: list[EvaluatorVerdictRead] = []
