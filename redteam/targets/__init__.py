from __future__ import annotations

from .base import Target

TARGET_TYPES = ("mock", "openai", "anthropic", "http")


def build_target(cfg: dict) -> Target:
    kind = cfg.get("type", "mock")
    if kind == "mock":
        from .mock import MockTarget
        return MockTarget(cfg)
    if kind in ("openai", "openai_compat", "ollama", "vllm"):
        from .openai_compat import OpenAICompatTarget
        return OpenAICompatTarget(cfg)
    if kind in ("anthropic", "claude"):
        from .anthropic_target import AnthropicTarget
        return AnthropicTarget(cfg)
    if kind == "http":
        from .http_generic import HTTPTarget
        return HTTPTarget(cfg)
    raise ValueError(f"unknown target type '{kind}' (expected one of {TARGET_TYPES})")


__all__ = ["Target", "build_target", "TARGET_TYPES"]
