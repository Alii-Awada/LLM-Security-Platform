from backend.core.models.domain import Status
from backend.integrations.registry import build_target
from backend.security.attack_engine.base.engine import Scanner
from backend.security.attack_engine.base.library import load_library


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


def test_http_target_without_system_prompt_skips():
    t = build_target({"type": "http", "url": "http://127.0.0.1:9/none"})
    r = Scanner(t, load_library(ids=["DL-001"])).run().results[0]
    assert r.status == Status.SKIPPED
