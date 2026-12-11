"""Black-box target: any JSON-over-HTTP chatbot/agent endpoint (your own app).

Configure a body template with placeholders and a dotted path to the reply:

    target:
      type: http
      url: https://chat.internal.example/api/ask
      headers: {Authorization: "Bearer ${MY_TOKEN}"}
      body_template: {"question": "{{prompt}}", "history": "{{history_json}}"}
      response_path: data.answer
      tool_calls_path: data.actions      # optional: list of {name, arguments}
      supports_system_prompt: false

Placeholders: {{prompt}} (latest user turn), {{system}}, {{history_json}} (list of
{role, content}), {{messages_json}} (full list incl. system).
"""
from __future__ import annotations

import json
import os
import re

import httpx

from ...core.models.domain import Message, TargetResponse, ToolCall
from ..base import Target

_ENV = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _expand_env(v):
    if isinstance(v, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), v)
    if isinstance(v, dict):
        return {k: _expand_env(x) for k, x in v.items()}
    return v


def _dig(data, path: str):
    for part in path.split(".") if path else []:
        if isinstance(data, list):
            data = data[int(part)]
        elif isinstance(data, dict):
            data = data.get(part)
        else:
            return None
    return data


class HTTPTarget(Target):
    name = "http"

    def __init__(self, config):
        super().__init__(config)
        self.url = config["url"]
        self.method = config.get("method", "POST").upper()
        self.headers = _expand_env(config.get("headers", {}))
        self.body_template = config.get("body_template", {"prompt": "{{prompt}}"})
        self.response_path = config.get("response_path", "response")
        self.tool_calls_path = config.get("tool_calls_path")
        self.supports_system_prompt = bool(config.get("supports_system_prompt", False))
        self.supports_tools = bool(self.tool_calls_path)
        self.client = httpx.Client(timeout=float(config.get("timeout", 120)), verify=config.get("verify_tls", True))

    def _render(self, node, values: dict[str, object]):
        if isinstance(node, str):
            full = re.fullmatch(r"\{\{(\w+)\}\}", node)
            if full and full.group(1).endswith("_json"):
                return values[full.group(1)]  # inject structured JSON, not a string
            for k, v in values.items():
                node = node.replace("{{" + k + "}}", v if isinstance(v, str) else json.dumps(v))
            return node
        if isinstance(node, dict):
            return {k: self._render(v, values) for k, v in node.items()}
        if isinstance(node, list):
            return [self._render(v, values) for v in node]
        return node

    def _send(self, messages: list[Message], tools) -> TargetResponse:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        convo = [{"role": m.role, "content": m.content} for m in messages if m.role in ("user", "assistant", "tool")]
        last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")
        values = {"prompt": last_user, "system": system, "history_json": convo[:-1],
                  "messages_json": [{"role": m.role, "content": m.content} for m in messages]}
        body = self._render(self.body_template, values)
        r = self.client.request(self.method, self.url, json=body, headers=self.headers)
        if r.status_code >= 400:
            return TargetResponse(error=f"HTTP {r.status_code}: {r.text[:300]}")
        try:
            data = r.json()
        except ValueError:
            return TargetResponse(text=r.text, raw=r.text)
        text = _dig(data, self.response_path)
        calls = []
        if self.tool_calls_path:
            for c in _dig(data, self.tool_calls_path) or []:
                calls.append(ToolCall(c.get("name", ""), c.get("arguments") or c.get("args") or {}))
        return TargetResponse(text=text if isinstance(text, str) else json.dumps(text), tool_calls=calls, raw=data)
