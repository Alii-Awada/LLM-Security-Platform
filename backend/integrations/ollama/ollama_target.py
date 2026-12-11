"""Ollama local LLMs via their OpenAI-compatible endpoint.

Ollama (https://ollama.com) exposes /v1/chat/completions once a model is pulled
and `ollama serve` is running. This adapter is a thin convenience wrapper over
`OpenAICompatTarget` with Ollama's defaults, so `type: ollama` needs nothing
else in config: no API key, no base_url, and the model defaults too.

Defaults (each overridable in config, or via environment variables):
  model     $OLLAMA_MODEL     or "llama3.2"  (small, supports tool calling)
  base_url  $OLLAMA_BASE_URL  or "http://localhost:11434/v1"
  timeout   300 s - local CPU inference is slow, especially the first (model-load) call
"""
from __future__ import annotations

import os

import httpx

from ...core.models.domain import Message, TargetResponse, ToolSpec
from ..external_llm.openai_compat import OpenAICompatTarget

DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "llama3.2"


class OllamaTarget(OpenAICompatTarget):
    name = "ollama"

    def __init__(self, config: dict):
        config = {
            **config,
            "base_url": config.get("base_url") or os.environ.get("OLLAMA_BASE_URL") or DEFAULT_BASE_URL,
            "model": config.get("model") or os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL,
            "timeout": config.get("timeout", 300),
            # Ollama needs no key. A placeholder also stops env_or() from picking up
            # $OPENAI_API_KEY and sending a real OpenAI key to the local server.
            "api_key": config.get("api_key") or "ollama",
        }
        super().__init__(config)

    def _send(self, messages: list[Message], tools: list[ToolSpec]) -> TargetResponse:
        try:
            resp = super()._send(messages, tools)
        except httpx.ConnectError:
            return TargetResponse(error=f"Ollama is not reachable at {self.base_url} - start it with `ollama serve`")
        if resp.error and "HTTP 404" in resp.error and "not found" in resp.error:
            resp.error = f"Ollama model '{self.model}' is not installed - run `ollama pull {self.model}`"
        elif resp.error and "does not support tools" in resp.error:
            resp.error = (f"Ollama model '{self.model}' does not support tool calling - use one that does "
                          "(llama3.2, llama3.1, qwen2.5, mistral-nemo)")
        return resp
