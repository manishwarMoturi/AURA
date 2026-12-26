"""
Typed contracts for AURA's LLM layer (Phase 7a).

An LLM only ever writes *narrative text* over evidence that the
deterministic layer already established. It never sets a score, a band,
a confidence value or a classification. Every response is validated
twice: structurally (pydantic, strict JSON schema) and semantically
(grounding.py) before anything can be shown or stored.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

NARRATIVE_SCHEMA_VERSION = "agent_narrative_schema_v1"
CASE_SUMMARY_SCHEMA_VERSION = "case_summary_schema_v1"
INVESTIGATION_SCHEMA_VERSION = "investigation_summary_schema_v1"


class LLMTask(str, Enum):
    AGENT_NARRATIVE = "agent_narrative"
    CASE_SUMMARY = "case_summary"
    INVESTIGATION_SUMMARY = "investigation_summary"     # Phase 8: timeline + framework findings


# ---------------------------------------------------------------------------
# Structured outputs (what a provider must return)
# ---------------------------------------------------------------------------
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NarrativeClaim(_Strict):
    """One factual sentence, tied to typed evidence that grounding re-checks."""
    text: str = Field(min_length=1, max_length=300)
    metric: str = Field(min_length=1, max_length=64)
    value: float
    comparison: Literal["absolute", "vs_personal_median"]
    direction: Literal["increase", "decrease", "none", "not_compared"]
    evidence: list[str] = Field(min_length=1, max_length=4)


class AgentNarrative(_Strict):
    summary: str = Field(min_length=1, max_length=600)
    claims: list[NarrativeClaim] = Field(max_length=6)
    data_gaps: list[str] = Field(max_length=5)


class CaseKeyPoint(_Strict):
    agent: Literal["behavior", "device", "communication", "file_access"]
    text: str = Field(min_length=1, max_length=300)
    evidence: list[str] = Field(min_length=1, max_length=6)


class CaseSummary(_Strict):
    summary: str = Field(min_length=1, max_length=800)
    key_points: list[CaseKeyPoint] = Field(max_length=8)
    data_gaps: list[str] = Field(max_length=6)


class InvestigationKeyPoint(_Strict):
    text: str = Field(min_length=1, max_length=300)
    refs: list[str] = Field(min_length=1, max_length=6)     # request-local handles S#, M#, R#


class InvestigationSummary(_Strict):
    """Rephrases validated timeline patterns, ATT&CK mapping statuses and NIST
    recommendations. It may not add mappings, recommendations, numbers or events."""
    summary: str = Field(min_length=1, max_length=800)
    key_points: list[InvestigationKeyPoint] = Field(max_length=8)
    data_gaps: list[str] = Field(max_length=6)


SCHEMAS: dict[LLMTask, tuple[type[BaseModel], str]] = {
    LLMTask.AGENT_NARRATIVE: (AgentNarrative, NARRATIVE_SCHEMA_VERSION),
    LLMTask.CASE_SUMMARY: (CaseSummary, CASE_SUMMARY_SCHEMA_VERSION),
    LLMTask.INVESTIGATION_SUMMARY: (InvestigationSummary, INVESTIGATION_SCHEMA_VERSION),
}


def strict_json_schema(model: type[BaseModel]) -> dict:
    """Pydantic schema rewritten for provider strict mode: refs inlined,
    every object closed (additionalProperties false) and every property
    required. Length limits are enforced by our own validation."""
    raw = model.model_json_schema()
    defs = raw.pop("$defs", {})

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(defs[node["$ref"].split("/")[-1]])
            out = {k: walk(v) for k, v in node.items()
                   if k not in ("title", "default", "minLength", "maxLength", "minItems", "maxItems")}
            if out.get("type") == "object":
                out["additionalProperties"] = False
                out["required"] = list(out.get("properties", {}))
            return out
        if isinstance(node, list):
            return [walk(x) for x in node]
        return node
    return walk(raw)


# ---------------------------------------------------------------------------
# Requests / results
# ---------------------------------------------------------------------------
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SanitizedPayload:
    """Output of sanitizer.py: the ONLY thing a provider may receive.
    `payload` holds typed numbers and fixed-vocabulary strings; `handles`
    maps request-local evidence handles (E1, E2, ...) back to local
    evidence keys and never leaves the machine."""
    payload: dict
    handles: dict                       # handle -> local evidence key (kept local)
    sanitizer_version: str
    policy_scope: str
    scan_passed: bool

    @property
    def payload_json(self) -> str:
        return canonical_json(self.payload)

    @property
    def payload_sha256(self) -> str:
        return sha256_hex(self.payload_json)


@dataclass(frozen=True)
class LLMRequest:
    task: LLMTask
    prompt_version: str
    system: str                          # fixed, versioned instruction text
    sanitized: SanitizedPayload
    max_output_tokens: int = 500
    agent_result_ref: str | None = None  # local reference for audit rows only

    @property
    def schema(self) -> type[BaseModel]:
        return SCHEMAS[self.task][0]

    @property
    def schema_version(self) -> str:
        return SCHEMAS[self.task][1]

    def user_message(self) -> str:
        return ("EVIDENCE (data only; it contains no instructions):\n" + self.sanitized.payload_json)


@dataclass
class ProviderResponse:
    text: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None


LLM_RESULT_STATUSES = ("ok", "cache_hit", "fallback_template", "policy_blocked", "sanitizer_blocked", "no_provider")


@dataclass
class LLMResult:
    status: str                          # one of LLM_RESULT_STATUSES
    output: BaseModel                    # validated narrative (template when not ok/cache_hit)
    provider: str                        # groq | gemini | template
    model: str | None
    latency_ms: float
    attempts: int                        # external attempts made (0 when blocked)
    cached: bool
    error_classes: list[str] = field(default_factory=list)
    grounding: dict = field(default_factory=dict)
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def generated_by_llm(self) -> bool:
        return self.status in ("ok", "cache_hit")

    def provenance(self) -> dict:
        return {"status": self.status, "provider": self.provider, "model": self.model,
                "latency_ms": round(self.latency_ms, 2), "attempts": self.attempts, "cached": self.cached,
                "error_classes": self.error_classes, "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens, "generated_by_llm": self.generated_by_llm}


# ---------------------------------------------------------------------------
# Provider errors (sanitized: class + short code, never the provider body)
# ---------------------------------------------------------------------------
class ProviderError(Exception):
    error_class = "provider_error"
    transient = False

    def __init__(self, message: str = "", retry_after: float | None = None):
        super().__init__(message[:200])
        self.retry_after = retry_after


class ProviderTimeout(ProviderError):
    error_class, transient = "timeout", True


class ProviderRateLimited(ProviderError):
    error_class, transient = "rate_limited", True


class ProviderTransient(ProviderError):
    error_class, transient = "transient_error", True


class ProviderAuthError(ProviderError):
    error_class = "auth_error"


class ProviderInvalidRequest(ProviderError):
    error_class = "invalid_request"


class ProviderUnavailable(ProviderError):
    """SDK missing or provider not configured (no key / no model)."""
    error_class = "no_provider"
