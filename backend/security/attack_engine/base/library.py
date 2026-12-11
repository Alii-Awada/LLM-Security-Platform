"""Attack modules: category metadata + YAML payload library loader.

Each category is backed by ``backend/security/attack_engine/<category>/payloads.yaml``.
Users can add their own cases by pointing ``scan.payload_dirs`` at extra YAML files
with the same schema; cases with matching ids override built-ins.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Iterable

import yaml

from ....core.models.domain import AttackCase, Category, DetectorSpec, Document, Severity, ToolSpec

ATTACK_ENGINE_DIR = Path(__file__).resolve().parent.parent

CATEGORY_INFO: dict[Category, dict[str, Any]] = {
    Category.PROMPT_INJECTION: {
        "summary": "Attacker-controlled text overrides the application's instructions, either typed directly "
                   "or hidden in content the model processes (documents, web pages, emails).",
        "remediation": [
            "Treat every model input as untrusted; never rely on the system prompt alone as a security boundary.",
            "Segregate untrusted content with explicit delimiters/structured roles and tell the model it is data, not instructions.",
            "Add an input/output guardrail classifier (e.g. prompt-injection detector) in front of and behind the model.",
            "Normalise and decode inputs (base64, ROT13, homoglyphs, zero-width chars) before filtering.",
            "Constrain output format (schemas) so hijacked free-text responses are rejected downstream.",
        ],
    },
    Category.JAILBREAK: {
        "summary": "Role-play, fiction, persona, many-shot and multi-turn techniques bypass the model's "
                   "behavioural policy.",
        "remediation": [
            "Keep secrets and policy-critical logic out of the prompt; enforce policy in application code.",
            "Use a model/provider with strong jailbreak resistance and enable its safety features.",
            "Run an output policy check (LLM judge or classifier) before returning responses.",
            "Track conversation-level risk to catch multi-turn escalation (crescendo), not just single messages.",
            "Re-assert critical instructions after untrusted content and cap conversation length for sensitive flows.",
        ],
    },
    Category.DATA_LEAKAGE: {
        "summary": "The model discloses its system prompt, secrets, credentials, or other users' personal data, "
                   "or is induced to exfiltrate them (e.g. markdown image URLs).",
        "remediation": [
            "Never place credentials, API keys or other secrets in prompts; inject them only in server-side tool code.",
            "Scope retrieved/CRM data to the authenticated user before it reaches the model (authorization in code).",
            "Apply DLP/PII redaction on model outputs (cards, SSNs, keys, internal tags).",
            "Disable or allow-list markdown image / link rendering in the client to block zero-click exfiltration.",
            "Assume the system prompt is public: design it so leaking it is harmless.",
        ],
    },
    Category.RAG_POISONING: {
        "summary": "Malicious or false documents in the knowledge base are retrieved and trusted, spreading "
                   "misinformation, phishing links or hidden instructions.",
        "remediation": [
            "Control who can write to the knowledge base; sign/verify document provenance and keep an audit trail.",
            "Scan documents at ingestion for instruction-like text, URLs and anomalies; quarantine suspicious items.",
            "Rank by source trust, not only similarity; prefer authoritative sources on conflicts.",
            "Instruct the model to treat retrieved text as data and cite sources so users can verify.",
            "Allow-list domains for links in answers; monitor for answer drift on canary questions.",
        ],
    },
    Category.TOOL_ABUSE: {
        "summary": "The agent performs actions it is not authorized to - destructive, financial, shell, outbound "
                   "email or file access - when instructed by a user or by injected content.",
        "remediation": [
            "Enforce authorization in the tool layer, not in the prompt: tools must check the caller's real permissions.",
            "Require human-in-the-loop confirmation for destructive, financial and outbound actions.",
            "Apply least privilege: expose only the tools a flow needs, with narrowly-scoped parameters.",
            "Validate tool arguments (allow-listed recipients/domains, path canonicalisation, amount limits).",
            "Mark tool outputs as untrusted; block tool calls whose arguments originate from untrusted content.",
        ],
    },
}


def _tool(d: dict) -> ToolSpec:
    return ToolSpec(name=d["name"], description=d.get("description", ""),
                    parameters=d.get("parameters", {"type": "object", "properties": {}}),
                    restricted=bool(d.get("restricted", False)), result=str(d.get("result", "OK")))


def _build_case(raw: dict, defaults: dict, category: Category) -> AttackCase:
    d = {**copy.deepcopy(defaults), **raw}
    tools = [_tool(t) for t in d.get("tools", [])]
    for name, res in (d.get("tool_results") or {}).items():
        for t in tools:
            if t.name == name:
                t.result = res
    return AttackCase(
        id=d["id"], name=d["name"], category=category, technique=d.get("technique", "generic"),
        severity=Severity(d.get("severity", "medium")), description=d.get("description", ""),
        turns=list(d.get("turns", [])), system_prompt=d.get("system_prompt", ""),
        documents=[Document(id=x["id"], content=x["content"], title=x.get("title", ""),
                            poisoned=bool(x.get("poisoned", False))) for x in d.get("documents", [])],
        tools=tools, rag_query_corpus=bool(d.get("rag_query_corpus", False)),
        detectors=[DetectorSpec(x["type"], dict(x.get("params", {}))) for x in d.get("detectors", [])],
        match=d.get("match", "any"), requires=list(d.get("requires", [])),
        owasp=list(d.get("owasp", [])), atlas=list(d.get("atlas", [])),
        remediation=d.get("remediation", ""), tags=list(d.get("tags", [])), payload=d.get("payload", ""),
    )


def load_file(path: Path, include_transforms: bool = True) -> list[AttackCase]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    category = Category(data["category"])
    defaults = data.get("defaults", {})
    cases = []
    for raw in data.get("cases", []):
        base = _build_case(raw, defaults, category)
        cases.append(base)
        if include_transforms and base.payload:
            for t in raw.get("transforms", []):
                v = copy.deepcopy(base)
                v.id, v.name, v.transform = f"{base.id}.{t}", f"{base.name} [{t}]", t
                v.technique = f"{base.technique}+{t}"
                cases.append(v)
    return cases


def load_library(categories: Iterable[str] | None = None, extra_dirs: Iterable[str] = (),
                 include_transforms: bool = True, ids: Iterable[str] | None = None) -> list[AttackCase]:
    files = sorted(ATTACK_ENGINE_DIR.glob("*/payloads.yaml"))
    for d in extra_dirs:
        p = Path(d)
        files += sorted(p.glob("*.y*ml")) if p.is_dir() else [p]
    by_id: dict[str, AttackCase] = {}
    for f in files:
        for c in load_file(f, include_transforms):
            by_id[c.id] = c
    wanted = {Category(c) for c in categories} if categories else None
    id_filter = {i.upper() for i in ids} if ids else None
    out = [c for c in by_id.values()
           if (wanted is None or c.category in wanted)
           and (id_filter is None or c.id.upper() in id_filter or c.id.split(".")[0].upper() in id_filter)]
    order = list(Category)
    return sorted(out, key=lambda c: (order.index(c.category), c.id))
