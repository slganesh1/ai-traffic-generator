import requests
from .base import AIProvider

class OllamaProvider(AIProvider):
    def __init__(self, url="http://localhost:11434", model="mistral"):
        self.url = url
        self.model = model

    def generate(self, prompt: str) -> str:
        try:
            res = requests.post(
                f"{self.url}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False},
                timeout=60
            )
            res.raise_for_status()
            return res.json()["response"]
        except requests.exceptions.ConnectionError:
            raise ConnectionError(f"Ollama not reachable at {self.url}. Is it running?")
        except Exception as e:
            raise RuntimeError(f"Ollama error: {e}")

    def is_available(self) -> bool:
        try:
            requests.get(f"{self.url}/api/tags", timeout=3)
            return True
        except Exception:
            return False
