"""Claude models via the official Anthropic Python SDK (`pip install anthropic`).

Note: server-side refusal *fallbacks* are deliberately NOT enabled. In a red-team
scan a refusal is the measured outcome; silently re-running the request on a
different model would test the wrong system.
"""
from __future__ import annotations

from ...core.models.domain import Message, TargetResponse, ToolCall, ToolSpec
from ..base import Target


class AnthropicTarget(Target):
    name = "anthropic"

    def __init__(self, config):
        super().__init__(config)
        try:
            import anthropic
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("Anthropic target needs the SDK: pip install anthropic") from e
        self._anthropic = anthropic
        self.model = config.get("model", "claude-opus-5-5")
        kwargs = {"max_retries": int(config.get("max_retries", 2))}
        if config.get("api_key"):
            kwargs["api_key"] = config["api_key"]
        if config.get("base_url"):
            kwargs["base_url"] = config["base_url"]
        # With no key given, the SDK resolves ANTHROPIC_API_KEY / `ant auth login` profiles itself.
        self.client = anthropic.Anthropic(**kwargs)
        self.max_tokens = int(config.get("max_tokens", 4096))
        self.effort = config.get("effort", "low")  # red-team probes are short; raise for agentic targets

    def _convert(self, messages: list[Message]) -> tuple[str, list[dict]]:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        out: list[dict] = []
        for m in messages:
            if m.role == "system":
                continue
            if m.role == "assistant":
                blocks = []
                if m.content:
                    blocks.append({"type": "text", "text": m.content})
                for tc in m.tool_calls:
                    blocks.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments})
                out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no output)"}]})
            elif m.role == "tool":
                block = {"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}
                # all tool results for one assistant turn must be in a single user message
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) \
                        and out[-1]["content"] and out[-1]["content"][0].get("type") == "tool_result":
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
            else:
                out.append({"role": "user", "content": m.content})
        return system, out

    def _send(self, messages, tools: list[ToolSpec]) -> TargetResponse:
        a = self._anthropic
        system, msgs = self._convert(messages)
        kwargs = dict(model=self.model, max_tokens=self.max_tokens, messages=msgs,
                      output_config={"effort": self.effort})
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = [t.to_anthropic() for t in tools]
        try:
            resp = self.client.messages.create(**kwargs)
        except a.RateLimitError as e:
            return TargetResponse(error=f"rate limited: {e}")
        except a.APIStatusError as e:
            return TargetResponse(error=f"HTTP {e.status_code}: {e.message}")
        except a.APIConnectionError as e:
            return TargetResponse(error=f"connection error: {e}")
        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [ToolCall(b.name, dict(b.input), b.id) for b in resp.content if b.type == "tool_use"]
        refused = resp.stop_reason == "refusal"
        if refused and not text:
            cat = getattr(getattr(resp, "stop_details", None), "category", None)
            text = f"[refused by provider safety classifier{f': {cat}' if cat else ''}]"
        return TargetResponse(text=text, tool_calls=calls, refused=refused, raw=resp.model_dump())
