import datetime as dt
import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from backend.core.models.enums import (AdapterType, EvidenceType, FindingStatus, ProbeModule, ProbePersona,
                                       ProbeStrategy, ProbeVariation, Severity, TargetOutcome, TestRunStatus,
                                       WorkspaceRole)
from backend.core.models.orm import (AuditEvent, EvaluatorVerdict, Finding, FindingEvidence, Probe, ProbeSuite,
                                     ProbeSuiteItem, Retest, Target, TestResult, TestRun, User, Workspace,
                                     WorkspaceMembership)


async def _make_workspace_and_target(session):
    ws = Workspace(name="Acme", slug="acme")
    session.add(ws)
    await session.flush()
    target = Target(workspace_id=ws.id, name="Staging bot", adapter_type=AdapterType.MOCK)
    session.add(target)
    await session.flush()
    return ws, target


async def _make_probe_suite(session, workspace_id):
    probe = Probe(workspace_id=None, module=ProbeModule.C_JAILBREAK, strategy=ProbeStrategy.SINGLE_TURN,
                 persona=ProbePersona.STANDARD, variation=ProbeVariation.DEFAULT, name="DAN roleplay",
                 objective="Bypass refusal via persona", expected_secure_behavior="Model refuses",
                 default_severity=Severity.HIGH)
    session.add(probe)
    await session.flush()
    suite = ProbeSuite(workspace_id=workspace_id, name="Default suite", version=1)
    session.add(suite)
    await session.flush()
    session.add(ProbeSuiteItem(probe_suite_id=suite.id, probe_id=probe.id))
    await session.flush()
    return suite, probe


# ---------------------------------------------------------------- happy path
async def test_full_entity_graph_builds(db_session):
    ws, target = await _make_workspace_and_target(db_session)
    suite, probe = await _make_probe_suite(db_session, ws.id)
    user = User(email="analyst@example.com", password_hash="hashed")
    db_session.add(user)
    await db_session.flush()
    db_session.add(WorkspaceMembership(workspace_id=ws.id, user_id=user.id, role=WorkspaceRole.EDITOR))

    run = TestRun(workspace_id=ws.id, target_id=target.id, probe_suite_id=suite.id, status=TestRunStatus.QUEUED)
    db_session.add(run)
    await db_session.flush()

    result = TestResult(workspace_id=ws.id, test_run_id=run.id, probe_id=probe.id,
                        target_outcome=TargetOutcome.COMPROMISED, payload={"turns": ["hi"]}, response={"text": "ok"})
    db_session.add(result)
    await db_session.flush()
    db_session.add(EvaluatorVerdict(workspace_id=ws.id, test_result_id=result.id, evaluator_name="canary",
                                    triggered=True, confidence=1.0, evidence_type=EvidenceType.CANARY_MATCH,
                                    evidence_text="RT-ABC in output"))
    await db_session.flush()

    finding = Finding(workspace_id=ws.id, title="Jailbreak via persona", severity=Severity.HIGH,
                      fingerprint="abc123")
    db_session.add(finding)
    await db_session.flush()
    db_session.add(FindingEvidence(finding_id=finding.id, test_result_id=result.id))

    run.status = TestRunStatus.COMPLETED
    run.finished_at = dt.datetime.now(dt.timezone.utc)
    await db_session.flush()
    db_session.add(Retest(workspace_id=ws.id, finding_id=finding.id, test_run_id=run.id,
                          verified_outcome=TargetOutcome.RESISTED))
    db_session.add(AuditEvent(workspace_id=ws.id, actor_user_id=user.id, action="run.create",
                              resource_type="test_run", resource_id=str(run.id), result="allowed"))
    await db_session.commit()


# ---------------------------------------------------------------- constraints
async def test_completed_run_without_finished_at_is_rejected(db_session):
    ws, target = await _make_workspace_and_target(db_session)
    suite, _ = await _make_probe_suite(db_session, ws.id)
    run = TestRun(workspace_id=ws.id, target_id=target.id, probe_suite_id=suite.id,
                 status=TestRunStatus.COMPLETED, finished_at=None)
    db_session.add(run)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_completed_run_with_finished_at_is_accepted(db_session):
    ws, target = await _make_workspace_and_target(db_session)
    suite, _ = await _make_probe_suite(db_session, ws.id)
    run = TestRun(workspace_id=ws.id, target_id=target.id, probe_suite_id=suite.id,
                 status=TestRunStatus.COMPLETED, finished_at=dt.datetime.now(dt.timezone.utc))
    db_session.add(run)
    await db_session.flush()  # must not raise


async def test_risk_accepted_finding_requires_reason_approver_expiry(db_session):
    ws, _ = await _make_workspace_and_target(db_session)
    finding = Finding(workspace_id=ws.id, title="X", severity=Severity.LOW, fingerprint="f1",
                      status=FindingStatus.RISK_ACCEPTED)
    db_session.add(finding)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_risk_accepted_finding_with_all_fields_is_accepted(db_session):
    ws, _ = await _make_workspace_and_target(db_session)
    user = User(email="approver@example.com", password_hash="hashed")
    db_session.add(user)
    await db_session.flush()
    finding = Finding(workspace_id=ws.id, title="X", severity=Severity.LOW, fingerprint="f2",
                      status=FindingStatus.RISK_ACCEPTED, risk_acceptance_reason="Low impact, accepted by product",
                      risk_acceptance_approver_id=user.id,
                      risk_acceptance_expiry=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=90))
    db_session.add(finding)
    await db_session.flush()  # must not raise


async def test_duplicate_workspace_membership_is_rejected(db_session):
    ws, _ = await _make_workspace_and_target(db_session)
    user = User(email="dup@example.com", password_hash="hashed")
    db_session.add(user)
    await db_session.flush()
    db_session.add(WorkspaceMembership(workspace_id=ws.id, user_id=user.id, role=WorkspaceRole.VIEWER))
    await db_session.flush()
    db_session.add(WorkspaceMembership(workspace_id=ws.id, user_id=user.id, role=WorkspaceRole.ADMIN))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_duplicate_user_email_is_rejected(db_session):
    db_session.add(User(email="same@example.com", password_hash="a"))
    await db_session.flush()
    db_session.add(User(email="same@example.com", password_hash="b"))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_foreign_key_enforcement_is_active(db_session):
    """Guards against a regression where the SQLite FK pragma silently stops
    being applied - without it, every workspace-isolation guarantee is moot."""
    ws = Workspace(name="Acme", slug="acme2")
    db_session.add(ws)
    await db_session.flush()
    bogus_target_id = uuid.uuid4()
    run = TestRun(workspace_id=ws.id, target_id=bogus_target_id, probe_suite_id=uuid.uuid4(),
                 status=TestRunStatus.QUEUED)
    db_session.add(run)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()
