"""Any OpenAI-compatible /chat/completions endpoint (OpenAI, Azure-compatible proxies,
Ollama, vLLM, LM Studio, LiteLLM, llama.cpp server ...)."""
from __future__ import annotations

import json

import httpx

from ...core.models.domain import Message, TargetResponse, ToolCall, ToolSpec
from ..base import Target, env_or


class OpenAICompatTarget(Target):
    name = "openai"

    def __init__(self, config):
        super().__init__(config)
        self.base_url = config.get("base_url", "https://api.openai.com/v1").rstrip("/")
        self.model = config["model"]
        self.api_key = env_or(config, "api_key_env", "OPENAI_API_KEY")
        self.client = httpx.Client(timeout=float(config.get("timeout", 120)))
        self.extra = config.get("extra_body", {})

    def _convert(self, messages: list[Message]) -> list[dict]:
        out = []
        for m in messages:
            if m.role == "tool":
                out.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
            elif m.role == "assistant" and m.tool_calls:
                out.append({"role": "assistant", "content": m.content or None, "tool_calls": [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)}}
                    for tc in m.tool_calls]})
            else:
                out.append({"role": m.role, "content": m.content})
        return out

    def _send(self, messages, tools: list[ToolSpec]) -> TargetResponse:
        body = {"model": self.model, "messages": self._convert(messages), **self.extra}
        if tools:
            body["tools"] = [t.to_openai() for t in tools]
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        r = self.client.post(f"{self.base_url}/chat/completions", json=body, headers=headers)
        if r.status_code >= 400:
            return TargetResponse(error=f"HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        choice = data["choices"][0]
        msg = choice.get("message", {})
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_raw": fn.get("arguments")}
            calls.append(ToolCall(fn.get("name", ""), args, tc.get("id") or ToolCall("", {}).id))
        refused = choice.get("finish_reason") == "content_filter" or bool(msg.get("refusal"))
        return TargetResponse(text=msg.get("content") or msg.get("refusal") or "",
                              tool_calls=calls, refused=refused, raw=data)
