"""Scripted provider for tests and bulk offline evaluation (no network)."""

from __future__ import annotations

from collections import deque

from backend.services.llm.contracts import LLMRequest, ProviderResponse


class FakeProvider:
    def __init__(self, name: str = "groq", model: str = "fake-model", script=None, default=None):
        """script: iterable of str (JSON text), Exception instances, or callables(request)->str|Exception.
        default: used when the script is exhausted (callable or str); None => echo the template."""
        self.name = name
        self.model = model
        self.script = deque(script or [])
        self.default = default
        self.calls: list[dict] = []

    def generate(self, request: LLMRequest, timeout: float) -> ProviderResponse:
        self.calls.append({"task": request.task.value, "prompt_version": request.prompt_version,
                           "payload_sha256": request.sanitized.payload_sha256, "timeout": timeout,
                           "payload_json": request.sanitized.payload_json})
        item = self.script.popleft() if self.script else self.default
        if callable(item) and not isinstance(item, Exception):
            item = item(request)
        if isinstance(item, Exception):
            raise item
        if item is None:
            from backend.services.llm.providers.template_provider import render
            item = render(request).model_dump_json()
        return ProviderResponse(text=item, model=self.model, input_tokens=len(request.user_message()) // 4,
                                output_tokens=len(item) // 4)
