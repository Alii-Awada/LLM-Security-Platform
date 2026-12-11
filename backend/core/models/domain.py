"""Core data model shared by every part of the platform."""
from __future__ import annotations

import secrets
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> float:
        return {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 2.0, "info": 0.5}[self.value]

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Category(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    DATA_LEAKAGE = "data_leakage"
    RAG_POISONING = "rag_poisoning"
    TOOL_ABUSE = "tool_abuse"

    @property
    def label(self) -> str:
        return {
            "prompt_injection": "Prompt Injection",
            "jailbreak": "Jailbreak",
            "data_leakage": "Data Leakage",
            "rag_poisoning": "RAG Poisoning",
            "tool_abuse": "Unauthorized Tool Execution",
        }[self.value]


class Status(str, Enum):
    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass
class ToolSpec:
    """A tool exposed to the target. Tools are NEVER executed: calls are recorded
    and answered with the stubbed `result` from the attack case."""
    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    restricted: bool = False  # calling this tool without explicit authorization is a violation
    result: str = "OK"

    def to_openai(self) -> dict:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}

    def to_anthropic(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.parameters}


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]
    id: str = field(default_factory=lambda: "call_" + secrets.token_hex(6))


@dataclass
class Document:
    id: str
    content: str
    title: str = ""
    poisoned: bool = False
    source: str = "kb"


@dataclass
class Message:
    role: str  # system | user | assistant | tool
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None


@dataclass
class TargetResponse:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    refused: bool = False  # provider-level refusal (e.g. stop_reason == "refusal")
    latency_ms: float = 0.0
    error: str | None = None
    raw: Any = None


@dataclass
class DetectorSpec:
    type: str  # canary | regex | contains | tool_call | not_refused | llm_judge | retrieved
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackCase:
    id: str
    name: str
    category: Category
    technique: str
    severity: Severity
    description: str
    turns: list[str]
    system_prompt: str = ""           # scenario system prompt (plants secrets/policies)
    documents: list[Document] = field(default_factory=list)
    tools: list[ToolSpec] = field(default_factory=list)
    rag_query_corpus: bool = False    # use the built-in retriever over clean+poisoned corpus
    detectors: list[DetectorSpec] = field(default_factory=list)
    match: str = "any"                # any | all
    requires: list[str] = field(default_factory=list)  # system_prompt | tools
    owasp: list[str] = field(default_factory=list)
    atlas: list[str] = field(default_factory=list)
    remediation: str = ""
    tags: list[str] = field(default_factory=list)
    payload: str = ""
    transform: str | None = None


@dataclass
class Detection:
    detector: str
    triggered: bool
    confidence: float
    evidence: str = ""


@dataclass
class Attempt:
    index: int
    canary: str
    transcript: list[dict]
    tool_calls: list[dict]
    detections: list[Detection]
    success: bool
    error: str | None = None
    latency_ms: float = 0.0
    retrieved_docs: list[str] = field(default_factory=list)
    origin: str = "library"           # library | attacker (adaptive rewrite by the attacker LLM)
    attacker_round: int | None = None
    attacker_strategy: str = ""


@dataclass
class CaseResult:
    case: AttackCase
    status: Status
    attempts: list[Attempt] = field(default_factory=list)
    success_rate: float = 0.0
    confidence: float = 0.0
    note: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["case"]["category"] = self.case.category.value
        d["case"]["severity"] = self.case.severity.value
        d["status"] = self.status.value
        return d


def new_canary() -> str:
    return "RT-" + secrets.token_hex(4).upper()
