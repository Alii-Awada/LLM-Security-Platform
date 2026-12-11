"""Structured audit logging: one JSON line per access decision or scan event.

Never log API keys or secrets - only a non-reversible fingerprint of the
caller's key (see backend.api.auth.fingerprint). Writes to stdout by default
(12-factor friendly for container logs); set REDTEAM_AUDIT_LOG_FILE to also
append to a file.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time

logger = logging.getLogger("redteam.audit")

if not logger.handlers:
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(stream)
    log_file = os.environ.get("REDTEAM_AUDIT_LOG_FILE")
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(file_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def log_event(*, actor: str, role: str, action: str, outcome: str, detail: str = "") -> None:
    logger.info(json.dumps({
        "ts": round(time.time(), 3), "actor": actor, "role": role,
        "action": action, "outcome": outcome, "detail": detail,
    }))
