# app/scanner/plugins/base.py
from abc import ABC, abstractmethod

class PluginBase(ABC):
    name: str = "base"
    severity: str = "info"  # info, low, medium

    @abstractmethod
    def run(self, url: str, resp_meta: dict) -> dict:
        """
        Synchronous plugin run (optional).
        """
        raise NotImplementedError()

    def run_async(self, url: str, resp_meta: dict):
        """
        Optional async wrapper. If not overridden, calls run() in sync manner.
        """
        return self.run(url, resp_meta)
