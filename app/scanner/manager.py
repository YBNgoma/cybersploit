# app/scanner/manager.py
import importlib
import pkgutil
import inspect
from app.scanner.plugins.base import PluginBase
import yaml
from typing import List

CONFIG_FILE = "config/plugins.yaml"

class PluginManager:
    def __init__(self, config_path=CONFIG_FILE):
        self.available = {}  # name -> class
        self.enabled = []
        self._discover_plugins()
        self._load_config(config_path)

    def _discover_plugins(self):
        # import all modules in app.scanner.plugins
        import app.scanner.plugins as plugins_pkg
        for finder, name, ispkg in pkgutil.iter_modules(plugins_pkg.__path__):
            module = importlib.import_module(f"app.scanner.plugins.{name}")
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if obj is not PluginBase and issubclass(obj, PluginBase):
                    self.available[obj.__name__] = obj

    def _load_config(self, path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
            enabled = cfg.get("enabled", [])
            self.enabled = []
            for e in enabled:
                # allow both class name or plugin name
                # match by class name
                cls = self.available.get(e)
                if cls:
                    self.enabled.append(cls())
        except FileNotFoundError:
            # default: enable HeaderChecks and TLSCheck if present
            for k, cls in self.available.items():
                if cls.__name__ in ("HeaderChecks", "TLSCheck"):
                    self.enabled.append(cls())

    def get_plugins(self) -> List[PluginBase]:
        return self.enabled
