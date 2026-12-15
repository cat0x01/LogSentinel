from abc import ABC,abstractmethod
class BaseCollector(ABC):
    @abstractmethod
    def poll(self): ...
