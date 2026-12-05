"""A small async wrapper around the official MCP Python client."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from dataclasses import dataclass

import anyio
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from .sandbox import Target

CALL_TIMEOUT = 20


@dataclass
class LiveTool:
    name: str
    description: str
    input_schema: dict


class Connection:
    def __init__(self, session: ClientSession):
        self.session = session

    async def list_tools(self) -> list[LiveTool]:
        result = await self.session.list_tools()
        return [LiveTool(t.name, t.description or "", t.inputSchema or {}) for t in result.tools]

    async def call(self, name: str, args: dict) -> str:
        """Call a tool and return its text output. Errors come back as text too."""
        try:
            with anyio.fail_after(CALL_TIMEOUT):
                result = await self.session.call_tool(name, args)
        except TimeoutError:
            return "[verdict] tool call timed out"
        except Exception as e:  # noqa: BLE001 - a failing tool is a result, not a crash
            return f"[verdict] tool call failed: {e}"
        parts = [getattr(c, "text", "") for c in result.content]
        return "\n".join(p for p in parts if p)


@asynccontextmanager
async def connect(target: Target, server_log=None):
    """Open an MCP session. Server log lines go to server_log (default: discarded)."""
    log = server_log or open(os.devnull, "w")
    try:
        async with stdio_client(target.params, errlog=log) as (read, write):
            async with ClientSession(read, write) as session:
                with anyio.fail_after(60):
                    await session.initialize()
                yield Connection(session)
    finally:
        if server_log is None:
            log.close()
