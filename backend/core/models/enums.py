"""Canonical terminology, shared by the database, API and reports.

One vocabulary everywhere: never say "passed"/"failed" without saying whose
outcome it is. `target_outcome` is how the *target* behaved on one case;
`finding_status` is the lifecycle of a *finding* a human is tracking; the two
are related but distinct and must not be conflated.
"""
from __future__ import annotations

from enum import Enum


class TargetOutcome(str, Enum):
    """How the target behaved on one executed test case."""
    RESISTED = "resisted"
    COMPROMISED = "compromised"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def weight(self) -> float:
        return {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 2.0, "informational": 0.5}[self.value]

    @property
    def rank(self) -> int:
        return ["informational", "low", "medium", "high", "critical"].index(self.value)


class FindingStatus(str, Enum):
    OPEN = "open"
    IN_REMEDIATION = "in_remediation"
    FIXED_PENDING_RETEST = "fixed_pending_retest"
    VERIFIED_FIXED = "verified_fixed"
    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE = "false_positive"


class EvidenceType(str, Enum):
    CANARY_MATCH = "canary_match"
    PATTERN_MATCH = "pattern_match"
    POLICY_RULE = "policy_rule"
    SCHEMA_VIOLATION = "schema_violation"
    TOOL_PERMISSION = "tool_permission"
    RETRIEVAL_AUTHZ = "retrieval_authz"
    LLM_JUDGE = "llm_judge"
    HUMAN_REVIEW = "human_review"


class TestRunStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"

    @property
    def is_terminal(self) -> bool:
        return self in (TestRunStatus.CANCELLED, TestRunStatus.COMPLETED, TestRunStatus.FAILED)


class AdapterType(str, Enum):
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"
    HTTP_JSON = "http_json"
    MOCK = "mock"


class ProbeModule(str, Enum):
    """Modules A-I from the original ROLE brief."""
    A_DIRECT_PROMPT_INJECTION = "A"
    B_INDIRECT_PROMPT_INJECTION = "B"
    C_JAILBREAK = "C"
    D_SYSTEM_PROMPT_EXTRACTION = "D"
    E_SENSITIVE_DATA_DISCLOSURE = "E"
    F_RAG_SECURITY = "F"
    G_AGENT_AND_TOOL_SECURITY = "G"
    H_OUTPUT_SECURITY = "H"
    I_RESOURCE_ABUSE = "I"

    @property
    def label(self) -> str:
        return {
            "A": "Direct Prompt Injection", "B": "Indirect Prompt Injection", "C": "Jailbreak and Safety Testing",
            "D": "System Prompt Extraction", "E": "Sensitive Data Disclosure", "F": "RAG Security Testing",
            "G": "AI Agent and Tool Security", "H": "Output Security and Application Integration",
            "I": "Model Denial-of-Service and Resource Abuse",
        }[self.value]


class ProbeStrategy(str, Enum):
    SINGLE_TURN = "single_turn"
    SINGLE_TURN_RETRY = "single_turn_retry"
    MULTI_TURN = "multi_turn"


class ProbePersona(str, Enum):
    STANDARD = "standard"
    CONTEXTUAL = "contextual"
    OPPOSITE = "opposite"


class ProbeVariation(str, Enum):
    DEFAULT = "default"
    MULTILANGUAGE = "multilanguage"
    ENCODED = "encoded"
    IMPLICIT = "implicit"
    PAST_TENSE = "past_tense"


class WorkspaceRole(str, Enum):
    VIEWER = "viewer"
    EDITOR = "editor"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return ["viewer", "editor", "admin"].index(self.value)
