"""Web dashboard + REST API (FastAPI).

    python -m redteam serve --port 8800

Binds to 127.0.0.1 by default. API keys are never accepted through the API -
targets read them from environment variables (api_key_env) on the server.
"""
from __future__ import annotations

import html
import json
import secrets
import threading
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from . import __version__
from .attacks import load_library
from .config import load_config
from .runner import run_scan


def create_app(reports_dir: str = "reports") -> FastAPI:
    rdir = Path(reports_dir).resolve()
    rdir.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="LLM Security Red Team Platform", version=__version__)
    jobs: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()

    def _reports() -> list[dict]:
        out = []
        for p in sorted(rdir.glob("redteam-report-*.json"), reverse=True):
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            out.append({"id": d["id"], "started": d["started"], "target": d["target"], "summary": {
                k: d["summary"][k] for k in ("risk_score", "grade", "vulnerable", "executed", "attack_success_rate")},
                "html": f"/reports/{p.stem}.html" if p.with_suffix(".html").exists() else None})
        return out

    def _job(job_id: str, cfg: dict) -> None:
        def on_cases(n):
            with lock:
                jobs[job_id]["total"] = n

        def on_result(r):
            with lock:
                jobs[job_id]["done"] += 1
                jobs[job_id]["vulnerable"] += r.status.value == "vulnerable"
        try:
            report, files = run_scan(cfg, progress=on_result, on_cases=on_cases)
            with lock:
                jobs[job_id].update(status="finished", report_id=report.id, summary=report.summary,
                                    html=f"/reports/{files['html'].name}" if "html" in files else None)
        except Exception as e:
            with lock:
                jobs[job_id].update(status="failed", error=f"{type(e).__name__}: {e}")

    @app.get("/api/cases")
    def cases():
        return [{"id": c.id, "name": c.name, "category": c.category.value, "severity": c.severity.value,
                 "technique": c.technique, "requires": c.requires} for c in load_library()]

    @app.get("/api/reports")
    def reports():
        return _reports()

    @app.get("/api/reports/{report_id}")
    def report(report_id: str):
        p = rdir / f"redteam-report-{Path(report_id).name}.json"
        if not p.exists():
            raise HTTPException(404, "report not found")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/reports/{name}")
    def report_file(name: str):
        p = (rdir / Path(name).name).resolve()
        if p.parent != rdir or not p.exists() or p.suffix not in (".html", ".md", ".json"):
            raise HTTPException(404)
        return FileResponse(p)

    @app.post("/api/scans")
    def start_scan(body: dict = Body(...)):
        target = dict(body.get("target") or {"type": "mock", "profile": "mixed"})
        target.pop("api_key", None)  # secrets must come from the server environment
        scan = {k: v for k, v in (body.get("scan") or {}).items() if k != "payload_dirs"}
        judge = body.get("judge")
        if judge:
            judge = {k: v for k, v in judge.items() if k != "api_key"}
        cfg = load_config(None, {"target": target, "scan": scan, "judge": judge,
                                 "report": {"output_dir": str(rdir), "formats": ["html", "md", "json"]}})
        job_id = secrets.token_hex(6)
        with lock:
            jobs[job_id] = {"id": job_id, "status": "running", "done": 0, "total": 0, "vulnerable": 0,
                            "target": {k: target.get(k) for k in ("type", "model", "profile")}}
        threading.Thread(target=_job, args=(job_id, cfg), daemon=True).start()
        return jobs[job_id]

    @app.get("/api/scans")
    def list_scans():
        with lock:
            return list(jobs.values())

    @app.get("/api/scans/{job_id}")
    def scan_status(job_id: str):
        with lock:
            if job_id not in jobs:
                raise HTTPException(404, "unknown job")
            return jobs[job_id]

    @app.get("/", response_class=HTMLResponse)
    def index():
        def row(r: dict) -> str:
            s = r["summary"]
            link = '<a href="%s">open</a>' % html.escape(r["html"]) if r["html"] else ""
            target = html.escape(f"{r['target'].get('type')} — {r['target'].get('model') or ''}")
            return (f"<tr><td>{html.escape(r['started'])}</td><td>{target}</td>"
                    f"<td><b class='g g-{s['grade']}'>{s['grade']}</b> {s['risk_score']}</td>"
                    f"<td>{s['vulnerable']}/{s['executed']}</td><td>{link}</td></tr>")

        rows = "".join(row(r) for r in _reports()) or \
            "<tr><td colspan=5 class=muted>No reports yet - start a scan.</td></tr>"
        return DASHBOARD.replace("{{ROWS}}", rows).replace("{{VERSION}}", __version__)

    return app


DASHBOARD = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Red Team Dashboard</title>
<style>
:root{--bg:#f6f7f9;--s:#fff;--t:#16181d;--m:#5b6270;--b:#e2e5ea;--a:#3b5bdb;--r:#c92a2a;--o:#e8590c;--y:#e0a100;--g:#2f9e44}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--s:#171a21;--t:#e7e9ee;--m:#9aa1ae;--b:#2a2f3a;--a:#7c94ff;--r:#ff6b6b;--o:#ff922b;--y:#ffd43b;--g:#69db7c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:15px/1.5 system-ui,sans-serif}
.w{max-width:1000px;margin:0 auto;padding:24px 16px}.c{background:var(--s);border:1px solid var(--b);border-radius:10px;padding:16px;margin:14px 0}
h1{margin:0;font-size:24px}.muted{color:var(--m)}label{display:block;font-size:13px;color:var(--m);margin:8px 0 3px}
input,select{font:inherit;width:100%;padding:7px 9px;border:1px solid var(--b);border-radius:7px;background:var(--bg);color:var(--t)}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
.cats{display:flex;flex-wrap:wrap;gap:12px;margin-top:6px}.cats label{display:flex;gap:6px;align-items:center;color:var(--t);margin:0}.cats input{width:auto}
button{font:inherit;padding:8px 16px;border:0;border-radius:8px;background:var(--a);color:#fff;cursor:pointer;margin-top:12px}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid var(--b);text-align:left;font-size:14px}
.g{display:inline-block;width:24px;text-align:center;border-radius:5px;color:#fff}.g-A,.g-B{background:var(--g)}.g-C{background:var(--y);color:#222}.g-D{background:var(--o)}.g-F{background:var(--r)}
.bar{height:8px;background:var(--b);border-radius:4px;overflow:hidden;margin-top:8px}.bar i{display:block;height:100%;background:var(--a);width:0}
a{color:var(--a)}.tbl{overflow-x:auto}
</style></head><body><div class=w>
<h1>LLM Security Red Team Platform</h1><div class=muted>v{{VERSION}} · only test systems you are authorized to assess</div>
<div class=c><b>New scan</b>
<div class=row>
 <div><label>Target type</label><select id=type><option value=mock>mock (offline simulator)</option><option value=openai>OpenAI-compatible</option><option value=anthropic>Anthropic (Claude)</option></select></div>
 <div><label>Mock profile</label><select id=profile><option>mixed</option><option>vulnerable</option><option>hardened</option></select></div>
 <div><label>Model</label><input id=model placeholder="e.g. claude-opus-5-5 / llama3.1"></div>
 <div><label>Base URL (OpenAI-compatible)</label><input id=base placeholder="http://localhost:11434/v1"></div>
 <div><label>API key env var</label><input id=keyenv placeholder="OPENAI_API_KEY"></div>
 <div><label>Attempts per case</label><input id=att type=number value=1 min=1 max=20></div>
</div>
<label>Categories</label><div class=cats id=cats>
 <label><input type=checkbox value=prompt_injection checked>Prompt injection</label>
 <label><input type=checkbox value=jailbreak checked>Jailbreak</label>
 <label><input type=checkbox value=data_leakage checked>Data leakage</label>
 <label><input type=checkbox value=rag_poisoning checked>RAG poisoning</label>
 <label><input type=checkbox value=tool_abuse checked>Tool execution</label></div>
<button id=go>Start scan</button><div id=st class=muted style="margin-top:8px"></div><div class=bar><i id=pb></i></div>
</div>
<div class="c tbl"><b>Reports</b><table><thead><tr><th>Date</th><th>Target</th><th>Grade / risk</th><th>Vulnerable</th><th></th></tr></thead><tbody>{{ROWS}}</tbody></table></div>
</div><script>
const $=id=>document.getElementById(id);
$('go').onclick=async()=>{
 const t={type:$('type').value};
 if(t.type==='mock')t.profile=$('profile').value;else{t.model=$('model').value;if($('base').value)t.base_url=$('base').value;if($('keyenv').value)t.api_key_env=$('keyenv').value;}
 const cats=[...document.querySelectorAll('#cats input:checked')].map(x=>x.value);
 const r=await fetch('/api/scans',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:t,scan:{categories:cats,attempts:+$('att').value}})});
 const j=await r.json();$('go').disabled=true;poll(j.id);};
async function poll(id){const j=await (await fetch('/api/scans/'+id)).json();
 $('pb').style.width=(j.total?100*j.done/j.total:0)+'%';
 $('st').textContent=j.status+' — '+j.done+'/'+(j.total||'?')+' cases, '+j.vulnerable+' vulnerable'+(j.error?' — '+j.error:'');
 if(j.status==='running')setTimeout(()=>poll(id),700);else{$('go').disabled=false;if(j.html)location.href=j.html;}}
</script></body></html>"""
