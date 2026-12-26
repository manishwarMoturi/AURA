"""Gemini provider (official `google-genai` SDK). JSON response schema, temperature 0,
no tools / search grounding / code execution. SDK retries disabled (attempts=1)."""

from __future__ import annotations

from backend.services.llm.configuration import ProviderSettings
from backend.services.llm.contracts import LLMRequest, ProviderResponse, ProviderUnavailable, strict_json_schema
from backend.services.llm.providers._errors import map_exception


class GeminiProvider:
    name = "gemini"

    def __init__(self, settings: ProviderSettings):
        self.settings = settings
        self.model = settings.model
        self._clients = {}

    def _client_for(self, timeout: float):
        if not self.settings.configured:
            raise ProviderUnavailable("gemini not configured")
        try:
            from google import genai
            from google.genai import types
        except ImportError as exc:  # pragma: no cover
            raise ProviderUnavailable("google-genai SDK not installed") from exc
        key = round(timeout, 1)
        if key not in self._clients:
            opts = types.HttpOptions(timeout=int(timeout * 1000), retry_options=types.HttpRetryOptions(attempts=1))
            self._clients[key] = genai.Client(api_key=self.settings.api_key, http_options=opts)
        return self._clients[key], types

    def build_config(self, request: LLMRequest, types):
        """No `tools` (no Google Search grounding, no code execution, no function calling)."""
        return types.GenerateContentConfig(
            system_instruction=request.system,
            response_mime_type="application/json",
            response_json_schema=strict_json_schema(request.schema),
            temperature=0,
            max_output_tokens=request.max_output_tokens,
            candidate_count=1,
        )

    def generate(self, request: LLMRequest, timeout: float) -> ProviderResponse:
        client, types = self._client_for(timeout)
        try:
            resp = client.models.generate_content(model=self.model, contents=request.user_message(),
                                                  config=self.build_config(request, types))
        except Exception as exc:  # noqa: BLE001
            raise map_exception(exc, "gemini") from None
        usage = getattr(resp, "usage_metadata", None)
        return ProviderResponse(text=resp.text or "", model=self.model,
                                input_tokens=getattr(usage, "prompt_token_count", None),
                                output_tokens=getattr(usage, "candidates_token_count", None))
