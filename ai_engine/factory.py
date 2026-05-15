import yaml
import os

def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "..", "config.yaml")
    with open(config_path) as f:
        return yaml.safe_load(f)

def get_ai(provider: str):
    cfg = load_config().get("ai", {})
    if provider == "ollama":
        from .ollama_provider import OllamaProvider
        oll   = cfg.get("ollama", {})
        url   = os.getenv("OLLAMA_URL",   oll.get("url",   "http://localhost:11434"))
        model = os.getenv("OLLAMA_MODEL", oll.get("model", "mistral"))
        return OllamaProvider(url=url, model=model)
    elif provider == "chatgpt":
        try:
            from .chatgpt_provider import ChatGPTProvider
        except ImportError:
            raise ImportError("openai package missing or outdated. Run: pip install --upgrade openai")
        model = os.getenv("OPENAI_MODEL", cfg.get("chatgpt", {}).get("model", "gpt-4o-mini"))
        return ChatGPTProvider(model=model)
    elif provider == "claude":
        try:
            from .claude_provider import ClaudeProvider
        except ImportError:
            raise ImportError("anthropic package missing. Run: pip install anthropic")
        model = os.getenv("CLAUDE_MODEL", cfg.get("claude", {}).get("model", "claude-opus-4-6"))
        return ClaudeProvider(model=model)
    else:
        raise ValueError(f"Unsupported AI provider: {provider}")
