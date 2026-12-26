"""LLM providers. Every provider exposes generate(request, timeout) -> ProviderResponse
and raises typed ProviderError subclasses. Providers never receive tools, never
browse and never execute code: requests are plain JSON-output completions."""
