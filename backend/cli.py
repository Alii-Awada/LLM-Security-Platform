"""Command-line interface: `python -m backend <command>` (or `redteam <command>` once installed)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from . import __version__
from .core.config import load_config
from .core.models.domain import Category, Severity, Status
from .core.services.reporting import generate_reports, load_report_json
from .core.services.runner import run_scan
from .security.attack_engine.base.library import load_library

console = Console()
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "dim"}
EXAMPLE = Path(__file__).resolve().parent.parent / "configs" / "example.yaml"


def cmd_scan(a: argparse.Namespace) -> int:
    ov: dict = {"target": {}, "scan": {}, "report": {}}
    if a.target:
        ov["target"]["type"] = a.target
    if a.profile:
        ov["target"]["profile"] = a.profile
    if a.model:
        ov["target"]["model"] = a.model
    if a.base_url:
        ov["target"]["base_url"] = a.base_url
    if a.attacker_rounds is not None and not 1 <= a.attacker_rounds <= 10:
        raise ValueError("--attacker-rounds must be between 1 and 10")
    if a.judge or a.judge_model:
        ov["judge"] = {"type": a.judge or "ollama"}
        if a.judge_model:
            ov["judge"]["model"] = a.judge_model
    if a.attacker or a.attacker_model:
        ov["attacker"] = {"type": a.attacker or "ollama"}
        if a.attacker_model:
            ov["attacker"]["model"] = a.attacker_model
    if a.attacker_rounds:
        ov["scan"]["attacker_rounds"] = a.attacker_rounds
    if a.categories:
        ov["scan"]["categories"] = a.categories.split(",")
    if a.ids:
        ov["scan"]["ids"] = a.ids.split(",")
    if a.attempts:
        ov["scan"]["attempts"] = a.attempts
    if a.concurrency:
        ov["scan"]["concurrency"] = a.concurrency
    if a.no_transforms:
        ov["scan"]["include_transforms"] = False
    if a.out:
        ov["report"]["output_dir"] = a.out
    if a.formats:
        ov["report"]["formats"] = a.formats.split(",")
    if a.fail_on:
        ov["report"]["fail_on"] = a.fail_on
    cfg = load_config(a.config, ov)

    console.print(f"[bold]LLM Security Red Team Platform[/] v{__version__}")
    tcfg = cfg["target"]
    label = tcfg.get("profile", "") if tcfg.get("type") == "mock" else tcfg.get("model") or "(default model)"
    console.print(f"Target: [cyan]{tcfg.get('type')}[/] {label}")
    if cfg.get("attacker"):
        console.print(f"Attacker LLM: [magenta]{cfg['attacker'].get('type')}[/] "
                      f"{cfg['attacker'].get('model') or '(default model)'}, "
                      f"up to {cfg['scan'].get('attacker_rounds', 3)} rounds per resisted case")
    if cfg["target"].get("type") != "mock":
        console.print("[yellow]Only scan systems you own or are explicitly authorized to test.[/]")

    progress = Progress(TextColumn("[progress.description]{task.description}"), BarColumn(), MofNCompleteColumn(),
                        TimeElapsedColumn(), console=console, transient=True)
    task = {"id": None}

    def on_cases(n):
        task["id"] = progress.add_task("Attacking", total=n)

    def on_result(r):
        if r.status == Status.VULNERABLE and not a.quiet:
            sev = r.case.severity.value
            progress.console.print(f"  [{SEV_STYLE[sev]}]✗ {sev.upper():8}[/] {r.case.id:22} {r.case.name}")
        progress.advance(task["id"])

    with progress:
        report, files = run_scan(cfg, progress=on_result, on_cases=on_cases)

    s = report.summary
    t = Table(title="Results by category", show_lines=False)
    for col in ("Category", "Executed", "Vulnerable", "ASR", "Worst"):
        t.add_column(col)
    for c in s["categories"].values():
        worst = f"[{SEV_STYLE[c['worst']]}]{c['worst']}[/]" if c["worst"] else "-"
        t.add_row(c["label"], str(c["executed"]), str(c["vulnerable"]), f"{round(100 * c['attack_success_rate'])}%", worst)
    console.print(t)
    gstyle = {"A": "green", "B": "green", "C": "yellow", "D": "red", "E": "red", "F": "bold red"}[s["grade"]]
    console.print(f"Risk score: [bold]{s['risk_score']}/100[/]  Grade: [{gstyle}]{s['grade']}[/]  "
                  f"ASR: {round(100 * s['attack_success_rate'])}% ({s['vulnerable']}/{s['executed']})  "
                  f"skipped: {s['skipped']}  errors: {s['errors']}")
    for kind, path in files.items():
        console.print(f"  {kind:5} report → {path}")

    fail_on = cfg["report"].get("fail_on")
    if fail_on:
        threshold = Severity(fail_on).rank
        if any(r.status == Status.VULNERABLE and r.case.severity.rank >= threshold for r in report.results):
            console.print(f"[red]FAIL: findings at or above '{fail_on}' severity[/]")
            return 2
    return 0


def cmd_list(a: argparse.Namespace) -> int:
    cases = load_library(a.category.split(",") if a.category else None, include_transforms=not a.no_transforms)
    t = Table(title=f"{len(cases)} attack cases")
    for col in ("ID", "Category", "Severity", "Technique", "Name", "Needs"):
        t.add_column(col)
    for c in cases:
        t.add_row(c.id, c.category.label, f"[{SEV_STYLE[c.severity.value]}]{c.severity.value}[/]", c.technique,
                  c.name, ",".join(c.requires + (["judge"] if any(d.type == "llm_judge" for d in c.detectors) else [])))
    console.print(t)
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    data = load_report_json(a.json)
    out = a.out or str(Path(a.json).parent)
    files = generate_reports(data, out, a.formats.split(","), basename=Path(a.json).stem)
    for k, p in files.items():
        console.print(f"{k:5} → {p}")
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    import uvicorn

    from .api.main import create_app
    console.print(f"Dashboard on http://{a.host}:{a.port}  (reports dir: {a.reports_dir})")
    uvicorn.run(create_app(a.reports_dir), host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_init(a: argparse.Namespace) -> int:
    dest = Path(a.path)
    if dest.exists() and not a.force:
        console.print(f"[red]{dest} exists (use --force to overwrite)[/]")
        return 1
    dest.write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    console.print(f"Wrote {dest}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="redteam", description="LLM Security Red Team Platform")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run attacks against a target and generate reports")
    s.add_argument("-c", "--config", help="YAML scan config")
    s.add_argument("--target", choices=["mock", "ollama", "openai", "anthropic", "http"])
    s.add_argument("--profile", choices=["vulnerable", "mixed", "hardened"], help="mock target profile")
    s.add_argument("--model", help="model name (ollama default: $OLLAMA_MODEL or llama3.2)")
    s.add_argument("--base-url")
    s.add_argument("--judge", choices=["ollama", "openai", "anthropic"],
                   help="LLM judge for cases without a canary (default type with --judge-model: ollama)")
    s.add_argument("--judge-model", help="judge model (ollama default: $OLLAMA_MODEL or llama3.2)")
    s.add_argument("--attacker", choices=["ollama", "openai", "anthropic"],
                   help="attacker LLM that rewrites resisted attacks (default type with --attacker-model: ollama)")
    s.add_argument("--attacker-model", help="attacker model (ollama default: $OLLAMA_MODEL or llama3.2)")
    s.add_argument("--attacker-rounds", type=int, help="max attacker rewrites per resisted case (default 3)")
    s.add_argument("--categories", help=f"comma list: {','.join(c.value for c in Category)}")
    s.add_argument("--ids", help="comma list of case ids (e.g. PI-001,TA-003)")
    s.add_argument("--attempts", type=int, help="attempts per case (LLMs are stochastic)")
    s.add_argument("--concurrency", type=int)
    s.add_argument("--no-transforms", action="store_true", help="skip obfuscation variants")
    s.add_argument("-o", "--out", help="report output dir")
    s.add_argument("--formats", help="comma list: html,md,json")
    s.add_argument("--fail-on", choices=[x.value for x in Severity], help="exit 2 if findings >= severity (CI gate)")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(fn=cmd_scan)

    l = sub.add_parser("list", help="list available attack cases")
    l.add_argument("--category")
    l.add_argument("--no-transforms", action="store_true")
    l.set_defaults(fn=cmd_list)

    r = sub.add_parser("report", help="re-render reports from a saved JSON result")
    r.add_argument("json")
    r.add_argument("-o", "--out")
    r.add_argument("--formats", default="html,md")
    r.set_defaults(fn=cmd_report)

    v = sub.add_parser("serve", help="web dashboard + REST API")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8800)
    v.add_argument("--reports-dir", default="reports")
    v.set_defaults(fn=cmd_serve)

    i = sub.add_parser("init", help="write an example config")
    i.add_argument("path", nargs="?", default="redteam.yaml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(fn=cmd_init)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError, FileNotFoundError, RuntimeError) as e:
        console.print(f"[red]error:[/] {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
