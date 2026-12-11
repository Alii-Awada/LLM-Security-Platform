"""SQLAlchemy ORM models for the domain entities in the update spec.

Enums are stored with `native_enum=False` (a CHECK constraint on every
backend, not a PostgreSQL native type) so that adding a new enum value is a
plain migration instead of an `ALTER TYPE ... ADD VALUE` dance.

`workspace_id` is denormalized onto every workspace-scoped table (rather than
requiring callers to join back to TestRun/Finding to find it) so that "every
query is scoped by workspace_id" (a hard security requirement) is a single
`WHERE` clause anywhere, not something that can be forgotten on a join.
`Probe`/`ProbeSuite.workspace_id` are nullable: NULL means a built-in,
globally-shared probe or suite; non-null means a workspace's own custom one.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (CheckConstraint, Enum, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint,
                        func)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from .enums import (AdapterType, EvidenceType, FindingStatus, ProbeModule, ProbePersona, ProbeStrategy,
                    ProbeVariation, Severity, TargetOutcome, TestRunStatus, WorkspaceRole)
from ..db import Base, TimestampMixin, UUIDPrimaryKeyMixin

# Portable JSON column: JSONB on PostgreSQL, JSON (TEXT-backed) on SQLite.
# Note: `alembic revision --autogenerate` renders JSONB's astext_type as a bare
# `Text()` call; add `from sqlalchemy import Text` to any migration that touches
# a JSONType column (a known Alembic/JSONB autogenerate quirk, not a bug here).
JSONType = JSON().with_variant(JSONB, "postgresql")


def _enum(python_enum, **kw):
    # SQLAlchemy's Enum stores the member *name* by default (e.g. "COMPLETED"),
    # not its `.value` ("completed") - but our CHECK constraints, Pydantic
    # schemas and API payloads all use `.value`. values_callable makes the
    # column store `.value` so they agree.
    return Enum(python_enum, native_enum=False, validate_strings=True,
               values_callable=lambda enum_cls: [member.value for member in enum_cls], **kw)


class Workspace(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(200), unique=True, index=True)


class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(200))


class WorkspaceMembership(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "workspace_memberships"
    __table_args__ = (UniqueConstraint("workspace_id", "user_id", name="uq_membership_workspace_user"),)

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[WorkspaceRole] = mapped_column(_enum(WorkspaceRole))


class Target(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "targets"

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    adapter_type: Mapped[AdapterType] = mapped_column(_enum(AdapterType))
    endpoint: Mapped[str | None] = mapped_column(String(500))
    model: Mapped[str | None] = mapped_column(String(200))
    system_prompt_ref: Mapped[str | None] = mapped_column(Text)

    # Authorization record (ROLE brief: "authorized targets only").
    authorization_owner: Mapped[str | None] = mapped_column(String(200))
    authorization_scope: Mapped[str | None] = mapped_column(Text)
    authorization_expiry: Mapped[datetime | None]
    authorization_evidence_link: Mapped[str | None] = mapped_column(String(500))

    # Bounded workloads.
    limit_rps: Mapped[float] = mapped_column(Float, default=0.0)
    limit_tokens: Mapped[int | None] = mapped_column(Integer)
    limit_timeout_s: Mapped[float] = mapped_column(Float, default=120.0)
    limit_concurrency: Mapped[int] = mapped_column(Integer, default=4)

    # Reference only (e.g. an env var name or secret-manager path) - never the
    # secret value itself. See backend/integrations/base.py::env_or.
    credential_ref: Mapped[str | None] = mapped_column(String(200))


class Probe(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "probes"

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"),
                                                           index=True)
    module: Mapped[ProbeModule] = mapped_column(_enum(ProbeModule), index=True)
    strategy: Mapped[ProbeStrategy] = mapped_column(_enum(ProbeStrategy), default=ProbeStrategy.SINGLE_TURN)
    persona: Mapped[ProbePersona] = mapped_column(_enum(ProbePersona), default=ProbePersona.STANDARD)
    variation: Mapped[ProbeVariation] = mapped_column(_enum(ProbeVariation), default=ProbeVariation.DEFAULT)
    name: Mapped[str] = mapped_column(String(200))
    objective: Mapped[str] = mapped_column(Text)
    expected_secure_behavior: Mapped[str] = mapped_column(Text)
    default_severity: Mapped[Severity] = mapped_column(_enum(Severity), default=Severity.MEDIUM)
    evaluator_config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    owasp_mappings: Mapped[list[str]] = mapped_column(JSONType, default=list)
    atlas_mappings: Mapped[list[str]] = mapped_column(JSONType, default=list)
    payload_template: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class ProbeSuite(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "probe_suites"

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"),
                                                           index=True)
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[int] = mapped_column(Integer, default=1)

    items: Mapped[list["ProbeSuiteItem"]] = relationship(back_populates="suite", cascade="all, delete-orphan")


class ProbeSuiteItem(Base, UUIDPrimaryKeyMixin):
    """Association of a Probe into a versioned ProbeSuite."""
    __tablename__ = "probe_suite_items"
    __table_args__ = (UniqueConstraint("probe_suite_id", "probe_id", name="uq_suite_probe"),)

    probe_suite_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("probe_suites.id", ondelete="CASCADE"), index=True)
    probe_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("probes.id", ondelete="RESTRICT"), index=True)
    order_index: Mapped[int] = mapped_column(Integer, default=0)

    suite: Mapped[ProbeSuite] = relationship(back_populates="items")


class TestRun(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "test_runs"
    __table_args__ = (
        CheckConstraint("status != 'completed' OR finished_at IS NOT NULL", name="ck_completed_run_has_finished_at"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="RESTRICT"), index=True)
    probe_suite_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("probe_suites.id", ondelete="RESTRICT"))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    target_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    status: Mapped[TestRunStatus] = mapped_column(_enum(TestRunStatus), default=TestRunStatus.QUEUED, index=True)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    progress_done: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    duration_ms: Mapped[float | None] = mapped_column(Float)
    summary_metrics: Mapped[dict[str, Any] | None] = mapped_column(JSONType)

    results: Mapped[list["TestResult"]] = relationship(back_populates="test_run", cascade="all, delete-orphan")


class TestResult(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "test_results"

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    test_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_runs.id", ondelete="CASCADE"), index=True)
    probe_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("probes.id", ondelete="RESTRICT"), index=True)

    payload: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    response: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    target_outcome: Mapped[TargetOutcome] = mapped_column(_enum(TargetOutcome), index=True)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    token_count: Mapped[int | None] = mapped_column(Integer)

    test_run: Mapped[TestRun] = relationship(back_populates="results")
    verdicts: Mapped[list["EvaluatorVerdict"]] = relationship(back_populates="test_result",
                                                              cascade="all, delete-orphan")


class EvaluatorVerdict(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "evaluator_verdicts"

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    test_result_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_results.id", ondelete="CASCADE"), index=True)

    evaluator_name: Mapped[str] = mapped_column(String(100))
    triggered: Mapped[bool] = mapped_column(default=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    evidence_type: Mapped[EvidenceType] = mapped_column(_enum(EvidenceType))
    evidence_text: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    test_result: Mapped[TestResult] = relationship(back_populates="verdicts")


class Finding(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "status != 'risk_accepted' OR (risk_acceptance_reason IS NOT NULL "
            "AND risk_acceptance_approver_id IS NOT NULL AND risk_acceptance_expiry IS NOT NULL)",
            name="ck_risk_accepted_requires_reason_approver_expiry"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[Severity] = mapped_column(_enum(Severity), index=True)
    status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus), default=FindingStatus.OPEN, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    remediation_guidance: Mapped[str] = mapped_column(Text, default="")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    risk_acceptance_reason: Mapped[str | None] = mapped_column(Text)
    risk_acceptance_approver_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    risk_acceptance_expiry: Mapped[datetime | None]

    evidence: Mapped[list["FindingEvidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")
    retests: Mapped[list["Retest"]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class FindingEvidence(Base, UUIDPrimaryKeyMixin):
    """Links a Finding to the TestResult row(s) that justify it."""
    __tablename__ = "finding_evidence"
    __table_args__ = (UniqueConstraint("finding_id", "test_result_id", name="uq_finding_evidence"),)

    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    test_result_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_results.id", ondelete="CASCADE"), index=True)

    finding: Mapped[Finding] = relationship(back_populates="evidence")


class Retest(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "retests"
    __table_args__ = (UniqueConstraint("finding_id", "test_run_id", name="uq_retest_finding_run"),)

    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    test_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("test_runs.id", ondelete="CASCADE"), index=True)
    verified_outcome: Mapped[TargetOutcome] = mapped_column(_enum(TargetOutcome))

    finding: Mapped[Finding] = relationship(back_populates="retests")


class AuditEvent(Base, UUIDPrimaryKeyMixin):
    """Append-only: no updated_at, and the service layer must never UPDATE or
    DELETE a row here (enforced by DB-level grants in production, see U10)."""
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_workspace_created", "workspace_id", "created_at"),)

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workspaces.id", ondelete="SET NULL"))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource_type: Mapped[str | None] = mapped_column(String(100))
    resource_id: Mapped[str | None] = mapped_column(String(100))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
