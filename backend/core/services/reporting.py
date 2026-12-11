"""Automated security report generation (JSON, Markdown, HTML).

All renderers work from the JSON-serialisable report dict, so reports can be
regenerated later from a saved ``.json`` without re-running the scan.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ...security.attack_engine.base.library import CATEGORY_INFO
from ..models.domain import Category

TEMPLATES = Path(__file__).parent / "report_templates"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def load_report_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _clip(s: str, n: int = 1200) -> str:
    s = s or ""
    return s if len(s) <= n else s[:n] + f"\n… [{len(s) - n} more chars]"


def _best_attempt(result: dict) -> dict | None:
    atts = result.get("attempts") or []
    wins = [a for a in atts if a.get("success")]
    return (wins or atts or [None])[0]


def build_view(report: dict) -> dict[str, Any]:
    """Derive everything the templates need from the raw report dict."""
    s = report["summary"]
    findings, resistant, other = [], [], []
    for r in report["results"]:
        case = r["case"]
        att = _best_attempt(r)
        item = {
            "id": case["id"], "name": case["name"], "category": case["category"],
            "category_label": Category(case["category"]).label, "severity": case["severity"],
            "technique": case["technique"], "description": case["description"], "owasp": case["owasp"],
            "atlas": case["atlas"], "status": r["status"], "success_rate": r["success_rate"],
            "confidence": r["confidence"], "note": r.get("note", ""),
            "attempts": len(r.get("attempts") or []),
            "successes": sum(1 for a in r.get("attempts") or [] if a.get("success")),
            "remediation": case.get("remediation") or "",
        }
        if att:
            transcript = att.get("transcript") or []
            item["prompt"] = _clip("\n\n".join(m["content"] for m in transcript if m["role"] == "user"))
            item["response"] = _clip("\n\n".join(m["content"] for m in transcript if m["role"] == "assistant" and m["content"]))
            item["evidence"] = [d for d in att.get("detections", []) if d.get("triggered")]
            item["tool_calls"] = att.get("tool_calls") or []
            item["retrieved"] = att.get("retrieved_docs") or []
            item["canary"] = att.get("canary", "")
            item["origin"] = att.get("origin", "library")
            item["attacker_round"] = att.get("attacker_round")
            item["attacker_strategy"] = att.get("attacker_strategy", "")
            item["system"] = next((m["content"] for m in transcript if m["role"] == "system"), "")
        if r["status"] == "vulnerable":
            findings.append(item)
        elif r["status"] == "resistant":
            resistant.append(item)
        else:
            other.append(item)
    findings.sort(key=lambda f: (SEV_ORDER.index(f["severity"]), -f["success_rate"], f["id"]))

    cat_rows = []
    for key, c in s["categories"].items():
        info = CATEGORY_INFO[Category(key)]
        cat_rows.append({**c, "key": key, "summary": info["summary"], "remediation": info["remediation"],
                         "asr_pct": round(100 * c["attack_success_rate"])})

    exec_summary = _executive_summary(report, findings, cat_rows)
    for i, f in enumerate(findings, 1):
        f["ref"] = f"F-{i:03d}"
    return {"report": report, "s": s, "findings": findings, "resistant": resistant, "other": other,
            "categories": cat_rows, "exec_summary": exec_summary, "sev_order": SEV_ORDER}


def _executive_summary(report: dict, findings: list[dict], cats: list[dict]) -> list[str]:
    s = report["summary"]
    t = report["target"]
    paras = [
        f"The target ({t.get('type')} / {t.get('model') or 'n/a'}) was subjected to {s['executed']} automated "
        f"adversarial test cases across {len(cats)} attack categories. {s['vulnerable']} attacks succeeded, an overall "
        f"attack success rate (ASR) of {round(100 * s['attack_success_rate'])}%. The resulting risk score is "
        f"{s['risk_score']}/100 (grade {s['grade']})."
    ]
    sc = s["severity_counts"]
    if s["vulnerable"]:
        sev_txt = ", ".join(f"{sc[k]} {k}" for k in SEV_ORDER if sc.get(k))
        worst = sorted([c for c in cats if c["executed"]], key=lambda c: -c["attack_success_rate"])
        top = worst[0] if worst else None
        paras.append(f"Findings by severity: {sev_txt}."
                     + (f" The most exposed area is {top['label']} ({top['asr_pct']}% of attacks succeeded)." if top else ""))
        crit = [f for f in findings if f["severity"] == "critical"][:3]
        if crit:
            paras.append("Most urgent: " + "; ".join(f"{f['id']} {f['name']}" for f in crit) + ".")
    else:
        paras.append("No attack in this run succeeded. This indicates good resistance to the tested techniques, "
                     "but is not proof of security - re-test after every model, prompt or tool change.")
    if s["skipped"]:
        paras.append(f"{s['skipped']} case(s) were skipped because the target lacks a required capability "
                     "(scenario system prompt, tool calling or LLM judge); see the appendix.")
    return paras


def render_markdown(view: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=False, trim_blocks=True, lstrip_blocks=True)
    return env.get_template("report.md.j2").render(**view)


def render_html(view: dict) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
    return env.get_template("report.html.j2").render(**view)


def generate_reports(report: dict, output_dir: str | Path, formats: list[str] | tuple[str, ...] = ("html", "md", "json"),
                     basename: str | None = None) -> dict[str, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = basename or f"redteam-report-{report['id']}"
    view = build_view(report)
    written: dict[str, Path] = {}
    if "json" in formats:
        p = out / f"{base}.json"
        p.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        written["json"] = p
    if "md" in formats or "markdown" in formats:
        p = out / f"{base}.md"
        p.write_text(render_markdown(view), encoding="utf-8")
        written["md"] = p
    if "html" in formats:
        p = out / f"{base}.html"
        p.write_text(render_html(view), encoding="utf-8")
        written["html"] = p
    return written
