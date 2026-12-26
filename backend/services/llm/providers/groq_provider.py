"""Groq provider (official `groq` SDK). JSON-schema structured output, temperature 0,
no tools. SDK retries are disabled (max_retries=0): the router owns retries."""

from __future__ import annotations

from backend.services.llm.configuration import ProviderSettings
from backend.services.llm.contracts import LLMRequest, ProviderResponse, ProviderUnavailable, strict_json_schema
from backend.services.llm.providers._errors import map_exception


class GroqProvider:
    name = "groq"

    def __init__(self, settings: ProviderSettings, reasoning_effort: str | None = "low"):
        self.settings = settings
        self.model = settings.model
        self.reasoning_effort = reasoning_effort
        self._client = None

    def _client_for(self, timeout: float):
        if not self.settings.configured:
            raise ProviderUnavailable("groq not configured")
        try:
            from groq import Groq
        except ImportError as exc:  # pragma: no cover
            raise ProviderUnavailable("groq SDK not installed") from exc
        if self._client is None:
            self._client = Groq(api_key=self.settings.api_key, max_retries=0, timeout=timeout)
        return self._client.with_options(timeout=timeout, max_retries=0)

    def build_kwargs(self, request: LLMRequest) -> dict:
        """The exact request body (inspected by tests): no tools, no tool_choice, no web search."""
        kw = {
            "model": self.model,
            "messages": [{"role": "system", "content": request.system},
                         {"role": "user", "content": request.user_message()}],
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": request.task.value, "strict": True,
                                                "schema": strict_json_schema(request.schema)}},
            "temperature": 0,
            "max_completion_tokens": request.max_output_tokens,
        }
        if self.reasoning_effort and (self.model or "").startswith("openai/gpt-oss"):
            kw["reasoning_effort"] = self.reasoning_effort
        return kw

    def generate(self, request: LLMRequest, timeout: float) -> ProviderResponse:
        client = self._client_for(timeout)
        try:
            resp = client.chat.completions.create(**self.build_kwargs(request))
        except Exception as exc:  # noqa: BLE001 - mapped to typed, sanitized errors
            raise map_exception(exc, "groq") from None
        text = (resp.choices[0].message.content or "") if resp.choices else ""
        usage = getattr(resp, "usage", None)
        return ProviderResponse(text=text, model=getattr(resp, "model", self.model),
                                input_tokens=getattr(usage, "prompt_tokens", None),
                                output_tokens=getattr(usage, "completion_tokens", None))
