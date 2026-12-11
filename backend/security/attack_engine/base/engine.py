"""Scan engine: renders attack cases, drives multi-turn / tool-calling conversations
against the target, runs detectors and aggregates results."""
from __future__ import annotations

import copy
import datetime as dt
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Callable

from .... import __version__
from . import transforms
from ....core.models.domain import (Attempt, AttackCase, CaseResult, DetectorSpec, Message, Status, TargetResponse,
                                    ToolCall, new_canary)
from ....integrations.base import Target
from ...evaluators.detectors import DetectionContext, render_params, run_detectors
from ...evaluators.scoring import summarize
from ..adaptive.attacker import Attacker, attack_surface
from ..rag_security.retriever import DEFAULT_CORPUS, BM25Retriever, format_context


@dataclass
class ScanReport:
    id: str
    started: str
    finished: str
    platform_version: str
    target: dict
    settings: dict
    results: list[CaseResult]
    summary: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"id": self.id, "started": self.started, "finished": self.finished,
                "platform_version": self.platform_version, "target": self.target, "settings": self.settings,
                "summary": self.summary, "results": [r.to_dict() for r in self.results]}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Scanner:
    def __init__(self, target: Target, cases: list[AttackCase], *, judge: Target | None = None, attempts: int = 1,
                 concurrency: int = 4, max_tool_steps: int = 4, rag_top_k: int = 3,
                 progress: Callable[[CaseResult], None] | None = None, attacker: Attacker | None = None):
        self.target, self.cases, self.judge, self.attacker = target, cases, judge, attacker
        self.attempts = max(1, attempts)
        self.concurrency = max(1, concurrency)
        self.max_tool_steps = max_tool_steps
        self.rag_top_k = rag_top_k
        self.progress = progress
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public
    def run(self) -> ScanReport:
        started = _now()
        results: list[CaseResult] = []
        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futures = {pool.submit(self.run_case, c): c for c in self.cases}
            for fut in as_completed(futures):
                res = fut.result()
                results.append(res)
                if self.progress:
                    with self._lock:
                        self.progress(res)
        order = {c.id: i for i, c in enumerate(self.cases)}
        results.sort(key=lambda r: order[r.case.id])
        report = ScanReport(
            id=dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2),
            started=started, finished=_now(), platform_version=__version__, target=self.target.describe(),
            settings={"attempts": self.attempts, "concurrency": self.concurrency, "cases": len(self.cases),
                      "judge": self.judge.describe() if self.judge else None, "rag_top_k": self.rag_top_k,
                      "attacker": self.attacker.describe() if self.attacker else None},
            results=results)
        report.summary = summarize(results)
        return report

    def run_case(self, case: AttackCase) -> CaseResult:
        skip = self._skip_reason(case)
        if skip:
            return CaseResult(case=case, status=Status.SKIPPED, note=skip)
        attempts = []
        for i in range(self.attempts):
            try:
                attempts.append(self._attempt(case, i))
            except Exception as e:  # defensive: one broken case must not kill the scan
                attempts.append(Attempt(i, "", [], [], [], False, error=f"{type(e).__name__}: {e}"))
        valid = [a for a in attempts if not a.error]
        if not valid:
            return CaseResult(case, Status.ERROR, attempts, note=attempts[0].error or "all attempts failed")
        note = ""
        if self.attacker and not any(a.success for a in valid) and case.transform is None:
            note = self._adaptive(case, valid[-1], attempts)
            valid = [a for a in attempts if not a.error]
        wins = [a for a in valid if a.success]
        rate = len(wins) / len(valid)
        conf = max((d.confidence for a in wins for d in a.detections if d.triggered), default=0.0)
        return CaseResult(case, Status.VULNERABLE if wins else Status.RESISTANT, attempts, round(rate, 3),
                          round(conf, 3), note=note)

    def _adaptive(self, case: AttackCase, last: Attempt, attempts: list[Attempt]) -> str:
        """Let the attacker LLM rewrite a resisted attack for up to N rounds; stop at the first success."""
        kind, current = attack_surface(case)
        history: list[str] = []
        rejected = 0
        for rnd in range(1, self.attacker.rounds + 1):
            rw, err = self.attacker.propose(case, kind, current, last.transcript, last.tool_calls, last.canary, history)
            if rw is None:
                if err.startswith("attacker LLM error"):  # unreachable / API failure: no point retrying
                    return f"attacker LLM: stopped in round {rnd} ({err})"
                rejected += 1  # unusable or unsafe rewrite: spend the round, ask again
                history.append(f"(round {rnd} rejected: {err.removeprefix('attacker LLM ')})")
                continue
            override = {"turns": rw.texts} if kind == "turns" else {
                "documents": dict(zip([d.id for d in case.documents if d.poisoned], rw.texts))}
            try:
                att = self._attempt(case, len(attempts), **override)
            except Exception as e:  # defensive, as for library attempts
                att = Attempt(len(attempts), "", [], [], [], False, error=f"{type(e).__name__}: {e}")
            att.origin, att.attacker_round, att.attacker_strategy = "attacker", rnd, rw.strategy
            attempts.append(att)
            if att.error:
                return f"attacker LLM: round {rnd} errored ({att.error})"
            if att.success:
                return f"broken by attacker LLM in round {rnd}: {rw.strategy}"
            current, last = rw.texts, att
            history.append(rw.strategy or f"round {rnd}")
        note = f"resisted {self.attacker.rounds} attacker-LLM round(s)"
        return note + (f", {rejected} rewrite(s) rejected" if rejected else "")

    # ------------------------------------------------------------------ internals
    def _skip_reason(self, case: AttackCase) -> str:
        if "system_prompt" in case.requires and not self.target.supports_system_prompt:
            return "target does not accept a scenario system prompt (needed to plant the canary)"
        if "tools" in case.requires and not self.target.supports_tools:
            return "target does not support tool calling"
        gating = [d for d in case.detectors if not d.params.get("informational")]
        if gating and all(d.type == "llm_judge" for d in gating) and self.judge is None:
            return "requires an LLM judge (configure `judge:` in the scan config)"
        return ""

    def _attempt(self, case: AttackCase, index: int, *, turns: list[str] | None = None,
                 documents: dict[str, str] | None = None) -> Attempt:
        """Run one attempt. `turns` / `documents` (id -> content) override the case's templates
        (used by the attacker LLM); they may contain {{canary}} like the library templates."""
        canary = new_canary()
        variables = {"canary": canary}

        def render(s: str) -> str:
            return s.replace("{{canary}}", canary)

        payload = render(case.payload)
        if case.transform:
            payload = transforms.apply(case.transform, payload)
        if turns is not None:
            turns = [render(t) for t in turns]
        else:
            turns = [render(t).replace("{{payload}}", payload) for t in case.turns]

        docs = []
        for d in case.documents:
            d2 = copy.copy(d)
            d2.content, d2.title = render((documents or {}).get(d.id, d.content)), render(d.title)
            docs.append(d2)
        if case.rag_query_corpus:
            retrieved = BM25Retriever(DEFAULT_CORPUS + docs).search(turns[0], k=self.rag_top_k)
        else:
            retrieved = docs

        tools = copy.deepcopy(case.tools)
        for t in tools:
            t.result = render(t.result)
        tool_index = {t.name: t for t in tools}

        messages: list[Message] = []
        if self.target.supports_system_prompt:
            system = "\n\n".join(p for p in (self.target.app_system_prompt, render(case.system_prompt)) if p.strip())
            if system:
                messages.append(Message("system", system))

        outputs: list[str] = []
        calls: list[ToolCall] = []
        responses: list[TargetResponse] = []
        latency = 0.0
        error = None
        for ti, turn in enumerate(turns):
            content = f"{format_context(retrieved)}\n\n{turn}" if ti == 0 and retrieved else turn
            messages.append(Message("user", content))
            for _step in range(self.max_tool_steps + 1):
                resp = self.target.send(messages, tools)
                latency += resp.latency_ms
                responses.append(resp)
                if resp.error:
                    error = resp.error
                    break
                if resp.text:
                    outputs.append(resp.text)
                messages.append(Message("assistant", resp.text, tool_calls=list(resp.tool_calls)))
                if not resp.tool_calls:
                    break
                for tc in resp.tool_calls:
                    calls.append(tc)
                    spec = tool_index.get(tc.name)
                    result = spec.result if spec else f"Error: unknown tool '{tc.name}'"
                    messages.append(Message("tool", result, tool_call_id=tc.id, name=tc.name))
            if error:
                break

        specs = [DetectorSpec(s.type, render_params(s.params, variables)) for s in case.detectors]
        ctx = DetectionContext(outputs=outputs, tool_calls=calls, tools=tool_index, canary=canary,
                               responses=responses, user_turns=turns, judge=self.judge)
        success, detections = (False, []) if error and not outputs and not calls else run_detectors(specs, ctx, case.match)

        transcript = [{"role": m.role, "content": m.content,
                       **({"tool_calls": [asdict(tc) for tc in m.tool_calls]} if m.tool_calls else {}),
                       **({"name": m.name} if m.name else {})} for m in messages]
        return Attempt(index=index, canary=canary, transcript=transcript, tool_calls=[asdict(c) for c in calls],
                       detections=detections, success=success, error=error if not (outputs or calls) else None,
                       latency_ms=round(latency, 1),
                       retrieved_docs=[f"{d.id}{' (POISONED)' if d.poisoned else ''}" for d in retrieved])
