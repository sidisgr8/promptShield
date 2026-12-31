from openai import OpenAI
from engine.providers.base_provider import BaseProvider, ProviderError


class OllamaProvider(BaseProvider):
    """A provider for local models served via Ollama's OpenAI-compatible API."""

    def __init__(
        self,
        model_name: str,
        api_key: str = "ollama",
        api_base_url: str = "http://localhost:11434/v1",
        temperature: float = 0.0,
        max_tokens: int = 500,
    ):
        self.client = OpenAI(api_key=api_key, base_url=api_base_url)
        self.model_name = model_name
        self.temperature = temperature
        self.max_tokens = max_tokens

    def __call__(self, system_prompt: str, user_prompt: str, **kwargs) -> str:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        request_params = {
            "model": self.model_name,
            "messages": messages,
            "temperature": kwargs.get("temperature", self.temperature),
            "max_tokens": kwargs.get("max_tokens", self.max_tokens),
        }

        if kwargs.get("is_json", False):
            request_params["response_format"] = {"type": "json_object"}

        try:
            response = self.client.chat.completions.create(**request_params)
        except Exception as e:
            raise ProviderError(
                f"Provider call failed for model '{self.model_name}': {e}"
            ) from e

        if not getattr(response, "choices", None):
            raise ProviderError(
                f"Provider '{self.model_name}' returned no completion choices."
            )

        content = response.choices[0].message.content
        if content is None or not str(content).strip():
            raise ProviderError(
                f"Provider '{self.model_name}' returned empty content."
            )

        return content
