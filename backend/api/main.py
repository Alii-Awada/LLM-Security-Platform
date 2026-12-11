"""Web dashboard + REST API (FastAPI).

    python -m backend serve --port 8800

Binds to 127.0.0.1 by default. Every route except /healthz requires an
`X-API-Key` header (see backend.api.auth) - the platform must never expose
its testing controls to unauthenticated callers. API keys are never accepted
through request bodies: targets read secrets from environment variables
(api_key_env) on the server.
"""
from __future__ import annotations

import json
import secrets
import sys
import threading
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from .. import __version__
from ..core.config import load_config
from ..core.schemas.scan import ScanRequest
from ..core.services.audit import log_event
from ..core.services.runner import run_scan
from ..security.attack_engine.base.library import load_library
from .auth import KeyStore, Principal, get_key_store, require_role
from .rate_limit import RateLimiter

SCAN_START_LIMIT = 10          # max scan starts...
SCAN_START_WINDOW_S = 60.0     # ...per rolling minute, per API key


def create_app(reports_dir: str = "reports") -> FastAPI:
    rdir = Path(reports_dir).resolve()
    rdir.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="LLM Security Red Team Platform", version=__version__)
    jobs: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()

    store = KeyStore()
    app.dependency_overrides[get_key_store] = lambda: store
    if store.generated_key:
        print(f"\n[redteam] No REDTEAM_API_KEYS configured - generated a one-time admin key for this process:\n"
              f"  X-API-Key: {store.generated_key}\n"
              f"Set REDTEAM_API_KEYS to configure persistent keys instead (see .env.example).\n", file=sys.stderr)

    scan_limiter = RateLimiter(max_calls=SCAN_START_LIMIT, window_seconds=SCAN_START_WINDOW_S)
    can_read = require_role("viewer", "admin", action="read")
    can_scan = require_role("admin", action="start_scan")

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

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/api/cases")
    def cases(principal: Principal = Depends(can_read)):
        return [{"id": c.id, "name": c.name, "category": c.category.value, "severity": c.severity.value,
                 "technique": c.technique, "requires": c.requires} for c in load_library()]

    @app.get("/api/reports")
    def reports(principal: Principal = Depends(can_read)):
        return _reports()

    @app.get("/api/reports/{report_id}")
    def report(report_id: str, principal: Principal = Depends(can_read)):
        p = rdir / f"redteam-report-{Path(report_id).name}.json"
        if not p.exists():
            raise HTTPException(404, "report not found")
        return json.loads(p.read_text(encoding="utf-8"))

    @app.get("/reports/{name}")
    def report_file(name: str, principal: Principal = Depends(can_read)):
        p = (rdir / Path(name).name).resolve()
        if p.parent != rdir or not p.exists() or p.suffix not in (".html", ".md", ".json"):
            raise HTTPException(404)
        return FileResponse(p)

    @app.post("/api/scans")
    def start_scan(body: ScanRequest, principal: Principal = Depends(can_scan)):
        if not scan_limiter.hit(principal.fingerprint):
            raise HTTPException(429, f"rate limit exceeded: max {SCAN_START_LIMIT} scan starts per "
                                     f"{int(SCAN_START_WINDOW_S)}s")
        target = body.target.model_dump(exclude_none=True)
        scan = body.scan.model_dump(exclude_none=True)
        judge = body.judge.model_dump(exclude_none=True) if body.judge else None
        attacker = body.attacker.model_dump(exclude_none=True) if body.attacker else None
        cfg = load_config(None, {"target": target, "scan": scan, "judge": judge, "attacker": attacker,
                                 "report": {"output_dir": str(rdir), "formats": ["html", "md", "json"]}})
        job_id = secrets.token_hex(6)
        with lock:
            jobs[job_id] = {"id": job_id, "status": "running", "done": 0, "total": 0, "vulnerable": 0,
                            "target": {k: target.get(k) for k in ("type", "model", "profile")}}
        log_event(actor=principal.fingerprint, role=principal.role, action="start_scan", outcome="ok",
                  detail=f"job={job_id} target={target.get('type')}")
        threading.Thread(target=_job, args=(job_id, cfg), daemon=True).start()
        return jobs[job_id]

    @app.get("/api/scans")
    def list_scans(principal: Principal = Depends(can_read)):
        with lock:
            return list(jobs.values())

    @app.get("/api/scans/{job_id}")
    def scan_status(job_id: str, principal: Principal = Depends(can_read)):
        with lock:
            if job_id not in jobs:
                raise HTTPException(404, "unknown job")
            return jobs[job_id]

    @app.get("/", response_class=HTMLResponse)
    def index():
        # Public shell with no embedded data: the browser can't attach a custom
        # X-API-Key header when navigating here directly, so all report data is
        # fetched client-side from the authenticated /api/* routes instead.
        return DASHBOARD.replace("{{VERSION}}", __version__)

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
<div class=c><b>API key</b><div class=row>
 <div><label>X-API-Key (stored in this browser's localStorage only)</label><input id=apikey placeholder="paste your key"></div>
</div></div>
<div class=c><b>New scan</b>
<div class=row>
 <div><label>Target type</label><select id=type><option value=ollama selected>Ollama (local)</option><option value=mock>mock (offline simulator)</option><option value=openai>OpenAI-compatible</option><option value=anthropic>Anthropic (Claude)</option></select></div>
 <div><label>Mock profile</label><select id=profile><option>mixed</option><option>vulnerable</option><option>hardened</option></select></div>
 <div><label>Model</label><input id=model value="llama3.2" placeholder="e.g. llama3.2 / qwen2.5"></div>
 <div><label>Base URL (blank = Ollama default)</label><input id=base placeholder="http://localhost:11434/v1"></div>
 <div><label>API key env var</label><input id=keyenv placeholder="OPENAI_API_KEY"></div>
 <div><label>Attempts per case</label><input id=att type=number value=1 min=1 max=20></div>
 <div><label>LLM judge model (Ollama; blank = no judge)</label><input id=judge placeholder="e.g. llama3.2"></div>
 <div><label>Attacker LLM model (Ollama; blank = off)</label><input id=attacker placeholder="e.g. llama3.2"></div>
 <div><label>Attacker rounds per resisted case</label><input id=rounds type=number value=3 min=1 max=5></div>
</div>
<label>Categories</label><div class=cats id=cats>
 <label><input type=checkbox value=prompt_injection checked>Prompt injection</label>
 <label><input type=checkbox value=jailbreak checked>Jailbreak</label>
 <label><input type=checkbox value=data_leakage checked>Data leakage</label>
 <label><input type=checkbox value=rag_poisoning checked>RAG poisoning</label>
 <label><input type=checkbox value=tool_abuse checked>Tool execution</label></div>
<button id=go>Start scan</button><div id=st class=muted style="margin-top:8px"></div><div class=bar><i id=pb></i></div>
</div>
<div class="c tbl"><b>Reports</b><table><thead><tr><th>Date</th><th>Target</th><th>Grade / risk</th><th>Vulnerable</th><th></th></tr></thead><tbody id=reportsBody><tr><td colspan=5 class=muted>Enter an API key above to load reports.</td></tr></tbody></table></div>
</div><script>
const $=id=>document.getElementById(id);
const keyInput=$('apikey');
keyInput.value=localStorage.getItem('rtApiKey')||'';
keyInput.onchange=()=>{localStorage.setItem('rtApiKey',keyInput.value);loadReports();};
const authHeaders=(extra={})=>({...extra,'X-API-Key':keyInput.value});
async function loadReports(){
 const body=$('reportsBody');
 if(!keyInput.value){body.innerHTML='<tr><td colspan=5 class=muted>Enter an API key above to load reports.</td></tr>';return;}
 const res=await fetch('/api/reports',{headers:authHeaders()});
 if(!res.ok){body.innerHTML=`<tr><td colspan=5 class=muted>${res.status===401?'Invalid API key.':'Error '+res.status+' loading reports.'}</td></tr>`;return;}
 const rows=await res.json();
 body.innerHTML=rows.length?rows.map(r=>{
  const s=r.summary,link=r.html?`<a href="#" data-report="${r.html}">open</a>`:'',target=`${r.target.type||''} — ${r.target.model||''}`;
  return `<tr><td>${r.started}</td><td>${target}</td><td><b class="g g-${s.grade}">${s.grade}</b> ${s.risk_score}</td><td>${s.vulnerable}/${s.executed}</td><td>${link}</td></tr>`;
 }).join(''):'<tr><td colspan=5 class=muted>No reports yet - start a scan.</td></tr>';
}
// Report files require X-API-Key, which plain link navigation can't send:
// fetch with the header and show the (self-contained) HTML from a blob URL.
async function openReport(url){
 const res=await fetch(url,{headers:authHeaders()});
 if(!res.ok){$('st').textContent='error '+res.status+' opening report';return;}
 location.href=URL.createObjectURL(new Blob([await res.text()],{type:'text/html'}));
}
$('reportsBody').addEventListener('click',e=>{const a=e.target.closest('a[data-report]');if(a){e.preventDefault();openReport(a.dataset.report);}});
loadReports();
$('go').onclick=async()=>{
 const t={type:$('type').value};
 if(t.type==='mock')t.profile=$('profile').value;else{t.model=$('model').value;if($('base').value)t.base_url=$('base').value;if($('keyenv').value)t.api_key_env=$('keyenv').value;}
 const cats=[...document.querySelectorAll('#cats input:checked')].map(x=>x.value);
 const r=await fetch('/api/scans',{method:'POST',headers:authHeaders({'Content-Type':'application/json'}),body:JSON.stringify({target:t,scan:{categories:cats,attempts:+$('att').value,attacker_rounds:+$('rounds').value},judge:$('judge').value.trim()?{type:'ollama',model:$('judge').value.trim()}:null,attacker:$('attacker').value.trim()?{type:'ollama',model:$('attacker').value.trim()}:null})});
 if(!r.ok){$('st').textContent='error '+r.status+': '+await r.text();return;}
 const j=await r.json();$('go').disabled=true;poll(j.id);};
async function poll(id){const res=await fetch('/api/scans/'+id,{headers:authHeaders()});const j=await res.json();
 $('pb').style.width=(j.total?100*j.done/j.total:0)+'%';
 $('st').textContent=j.status+' — '+j.done+'/'+(j.total||'?')+' cases, '+j.vulnerable+' vulnerable'+(j.error?' — '+j.error:'');
 if(j.status==='running')setTimeout(()=>poll(id),700);else{$('go').disabled=false;loadReports();if(j.html)openReport(j.html);}}
</script></body></html>"""
