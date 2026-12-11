import json

from backend.integrations.registry import build_target
from backend.security.attack_engine.base.engine import Scanner
from backend.security.attack_engine.base.library import load_library
from backend.core.services.reporting import generate_reports


def _scan(profile, **kw):
    return Scanner(build_target({"type": "mock", "profile": profile}), load_library(**kw)).run()


def test_reports_written(tmp_path):
    rep = _scan("mixed", categories=["tool_abuse", "rag_poisoning"])
    files = generate_reports(rep.to_dict(), tmp_path)
    assert set(files) == {"html", "md", "json"}
    html = files["html"].read_text()
    assert "Executive summary" in html and "TA-003" in html
    data = json.loads(files["json"].read_text())
    assert data["summary"]["executed"] > 0
    assert "## 3. Findings" in files["md"].read_text()
