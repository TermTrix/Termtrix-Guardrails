
from abc import ABC, abstractmethod


class BaseLLMProvider(ABC):

    @abstractmethod
    async def generate(self, messages, model, **kwargs):
        pass


