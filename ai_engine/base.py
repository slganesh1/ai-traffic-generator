from abc import ABC, abstractmethod

class AIProvider(ABC):
    @abstractmethod
    def generate(self, prompt: str) -> str:
        pass

    def is_available(self) -> bool:
        return True
