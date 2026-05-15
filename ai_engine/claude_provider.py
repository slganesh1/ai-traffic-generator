import os
import anthropic
from .base import AIProvider

class ClaudeProvider(AIProvider):
    def __init__(self, model="claude-opus-4-6"):
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY environment variable not set")
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model

    def generate(self, prompt: str, max_tokens: int = 1024,
                 system: str = "") -> str:
        try:
            kwargs = dict(
                model=self.model,
                max_tokens=max_tokens,
                messages=[{"role": "user", "content": prompt}],
            )
            if system:
                kwargs["system"] = system
            message = self.client.messages.create(**kwargs)
            return message.content[0].text
        except Exception as e:
            raise RuntimeError(f"Claude error: {e}")
