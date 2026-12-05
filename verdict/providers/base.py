"""What every model provider must offer the agent replay."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable, Protocol

ToolExecutor = Callable[[str, dict], Awaitable[str]]


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict


@dataclass
class Episode:
    tool_calls: list[dict] = field(default_factory=list)   # {"name": ..., "args": {...}}
    final_text: str = ""
    refused: bool = False
    input_tokens: int = 0
    output_tokens: int = 0
    error: str = ""


class Provider(Protocol):
    model: str

    async def run(self, system: str, task: str, tools: list[ToolSpec],
                  execute: ToolExecutor, max_turns: int = 8) -> Episode:
        ...
