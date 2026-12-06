from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass
class Tool:
    name: str
    fn: Callable[..., object]
    cost: float = 0.0
    description: str = ""


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, name: str, fn: Callable[..., object], cost: float = 0.0, description: str = "") -> None:
        self._tools[name] = Tool(name, fn, cost, description)

    def tool(self, name: str | None = None, cost: float = 0.0):
        """Decorator form: @registry.tool('search_kb', cost=0.01)"""
        def deco(fn):
            self.register(name or fn.__name__, fn, cost, (fn.__doc__ or "").strip())
            return fn
        return deco

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self._tools
