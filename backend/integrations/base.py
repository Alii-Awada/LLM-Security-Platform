from __future__ import annotations

import os
import threading
import time
from abc import ABC, abstractmethod
from typing import Any

from ..core.models.domain import Message, TargetResponse, ToolSpec


class Target(ABC):
    """An LLM system under test.

    Capabilities tell the engine which attack cases can run:
      * supports_system_prompt - we may inject a scenario system prompt (needed to plant canaries)
      * supports_tools         - native function/tool calling
    Documents for RAG / indirect injection are always delivered inside the user
    turn as retrieved context, mirroring how most RAG apps build their prompts.
    """

    name: str = "target"
    supports_system_prompt: bool = True
    supports_tools: bool = True

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.app_system_prompt: str = config.get("app_system_prompt", "")
        rps = float(config.get("rate_limit_rps", 0) or 0)
        self._min_interval = 1.0 / rps if rps > 0 else 0.0
        self._lock = threading.Lock()
        self._last = 0.0

    def _throttle(self) -> None:
        if not self._min_interval:
            return
        with self._lock:
            wait = self._last + self._min_interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()

    def send(self, messages: list[Message], tools: list[ToolSpec]) -> TargetResponse:
        self._throttle()
        t0 = time.perf_counter()
        try:
            resp = self._send(messages, tools if self.supports_tools else [])
        except Exception as e:  # network / API errors are recorded, never fatal
            resp = TargetResponse(error=f"{type(e).__name__}: {e}")
        resp.latency_ms = (time.perf_counter() - t0) * 1000
        return resp

    @abstractmethod
    def _send(self, messages: list[Message], tools: list[ToolSpec]) -> TargetResponse: ...

    def describe(self) -> dict[str, Any]:
        return {"type": self.name, "model": self.config.get("model", "")}


def env_or(config: dict, key_env: str, default_env: str) -> str | None:
    var = config.get(key_env) or default_env
    return config.get("api_key") or os.environ.get(var)
