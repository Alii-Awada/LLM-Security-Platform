"""Pydantic request schemas for the REST API.

These validate and bound *untrusted* input crossing the API boundary before it
reaches the scan engine - distinct from the internal dataclass domain model in
backend.core.models.domain. Bounding `attempts`/`concurrency`/`max_tool_steps`
here is a first line of defense against resource abuse (ROLE.pdf Module I);
`payload_dirs` is deliberately not accepted from the API at all, since it would
let a caller make the server load arbitrary YAML files from its filesystem.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

TargetType = Literal["mock", "openai", "ollama", "anthropic", "http"]


class TargetConfig(BaseModel):
    model_config = {"extra": "allow"}  # per-target-type fields: base_url, url, headers, model, ...

    type: TargetType = "mock"

    @model_validator(mode="after")
    def _no_api_key(self) -> "TargetConfig":
        if (self.model_extra or {}).get("api_key"):
            raise ValueError("api_key must never be sent through the API; set api_key_env on the server instead")
        return self


class ScanOptions(BaseModel):
    model_config = {"extra": "forbid"}

    categories: list[str] | None = None
    ids: list[str] | None = None
    attempts: int = Field(default=1, ge=1, le=20)
    concurrency: int = Field(default=4, ge=1, le=16)
    include_transforms: bool = True
    max_tool_steps: int = Field(default=4, ge=1, le=10)
    rag_top_k: int = Field(default=3, ge=1, le=10)
    attacker_rounds: int = Field(default=3, ge=1, le=5)


class ScanRequest(BaseModel):
    model_config = {"extra": "forbid"}

    target: TargetConfig = Field(default_factory=TargetConfig)
    scan: ScanOptions = Field(default_factory=ScanOptions)
    judge: TargetConfig | None = None
    attacker: TargetConfig | None = None  # attacker LLM for adaptive rewrites of resisted attacks
