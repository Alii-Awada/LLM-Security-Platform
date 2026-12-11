from __future__ import annotations

from .base import Target

TARGET_TYPES = ("mock", "openai", "ollama", "anthropic", "http")


def build_target(cfg: dict) -> Target:
    kind = cfg.get("type", "mock")
    if kind == "mock":
        from .mock import MockTarget
        return MockTarget(cfg)
    if kind in ("openai", "openai_compat", "vllm"):
        from .external_llm.openai_compat import OpenAICompatTarget
        return OpenAICompatTarget(cfg)
    if kind == "ollama":
        from .ollama.ollama_target import OllamaTarget
        return OllamaTarget(cfg)
    if kind in ("anthropic", "claude"):
        from .external_llm.anthropic_target import AnthropicTarget
        return AnthropicTarget(cfg)
    if kind == "http":
        from .external_llm.http_generic import HTTPTarget
        return HTTPTarget(cfg)
    raise ValueError(f"unknown target type '{kind}' (expected one of {TARGET_TYPES})")


__all__ = ["Target", "build_target", "TARGET_TYPES"]
