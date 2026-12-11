"""High-level helper used by both the CLI and the web API."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from ...integrations.registry import build_target
from ...security.attack_engine.adaptive.attacker import Attacker
from ...security.attack_engine.base.engine import ScanReport, Scanner
from ...security.attack_engine.base.library import load_library
from ..models.domain import CaseResult
from .reporting import generate_reports


def run_scan(cfg: dict, progress: Callable[[CaseResult], None] | None = None,
             on_cases: Callable[[int], None] | None = None) -> tuple[ScanReport, dict[str, Path]]:
    sc = cfg["scan"]
    cases = load_library(sc.get("categories"), sc.get("payload_dirs") or [], sc.get("include_transforms", True),
                         sc.get("ids"))
    if not cases:
        raise ValueError("no attack cases matched the selected categories/ids")
    if on_cases:
        on_cases(len(cases))
    target = build_target(cfg["target"])
    judge = build_target(cfg["judge"]) if cfg.get("judge") else None
    attacker = (Attacker(build_target(cfg["attacker"]), rounds=int(sc.get("attacker_rounds", 3)))
                if cfg.get("attacker") else None)
    scanner = Scanner(target, cases, judge=judge, attempts=int(sc.get("attempts", 1)),
                      concurrency=int(sc.get("concurrency", 4)), max_tool_steps=int(sc.get("max_tool_steps", 4)),
                      rag_top_k=int(sc.get("rag_top_k", 3)), progress=progress,
                      attacker=attacker)
    report = scanner.run()
    rc = cfg["report"]
    files = generate_reports(report.to_dict(), rc.get("output_dir", "reports"), rc.get("formats", ["html", "md", "json"]))
    return report, files
