"""Scan configuration (YAML) with sane defaults and ${ENV} expansion."""
from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "target": {"type": "mock", "profile": "mixed"},
    "judge": None,
    "attacker": None,                # attacker LLM for adaptive rewrites, e.g. {type: ollama, model: llama3.2}
    "scan": {
        "categories": None,          # None = all
        "ids": None,
        "attempts": 1,
        "concurrency": 4,
        "include_transforms": True,
        "max_tool_steps": 4,
        "rag_top_k": 3,
        "attacker_rounds": 3,        # max rewrites per resisted case (only with `attacker:`)
        "payload_dirs": [],
    },
    "report": {"output_dir": "reports", "formats": ["html", "md", "json"], "fail_on": None},
}

_ENV = re.compile(r"\$\{([A-Za-z0-9_]+)(?::-(.*?))?\}")


def _expand(v):
    if isinstance(v, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), v)
    if isinstance(v, list):
        return [_expand(x) for x in v]
    if isinstance(v, dict):
        return {k: _expand(x) for k, x in v.items()}
    return v


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> dict:
    data = {}
    if path:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    cfg = _merge(DEFAULTS, _expand(data))
    if overrides:
        cfg = _merge(cfg, overrides)
    # app_system_prompt can be given at top level for convenience
    if cfg.get("app_system_prompt") and "app_system_prompt" not in cfg["target"]:
        cfg["target"]["app_system_prompt"] = cfg["app_system_prompt"]
    return cfg
