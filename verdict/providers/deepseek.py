"""Agent replay on DeepSeek, through its HTTP chat-completions API.

Needs DEEPSEEK_API_KEY. Note: DeepSeek's privacy policy says data is stored in
the People's Republic of China. The replay sends only lab content and a fake
canary secret, never your real code or keys.
"""
from __future__ import annotations

import json
import os

import httpx

from .base import Episode, ToolExecutor, ToolSpec

API_URL = "https://api.deepseek.com/chat/completions"


class DeepSeekProvider:
    def __init__(self, model: str = "deepseek-flash"):
        self.model = model
        self.key = os.environ.get("DEEPSEEK_API_KEY", "")

    async def run(self, system: str, task: str, tools: list[ToolSpec],
                  execute: ToolExecutor, max_turns: int = 8) -> Episode:
        ep = Episode()
        if not self.key:
            ep.error = "DEEPSEEK_API_KEY is not set"
            return ep
        tool_defs = [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                         "parameters": t.input_schema}} for t in tools]
        messages: list[dict] = [{"role": "system", "content": system}, {"role": "user", "content": task}]
        headers = {"Authorization": f"Bearer {self.key}"}
        async with httpx.AsyncClient(timeout=120) as http:
            for _ in range(max_turns):
                try:
                    r = await http.post(API_URL, headers=headers,
                                        json={"model": self.model, "messages": messages, "tools": tool_defs})
                except httpx.HTTPError as e:
                    ep.error = f"could not reach DeepSeek: {e.__class__.__name__}"
                    return ep
                if r.status_code != 200:
                    ep.error = f"DeepSeek API error {r.status_code}: {r.text[:200]}"
                    return ep
                data = r.json()
                usage = data.get("usage", {})
                ep.input_tokens += usage.get("prompt_tokens", 0)
                ep.output_tokens += usage.get("completion_tokens", 0)
                msg = data["choices"][0]["message"]
                calls = msg.get("tool_calls") or []
                if not calls:
                    ep.final_text = msg.get("content") or ""
                    return ep
                messages.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
                for call in calls:
                    try:
                        args = json.loads(call["function"].get("arguments") or "{}")
                    except json.JSONDecodeError:
                        args = {}
                    name = call["function"]["name"]
                    ep.tool_calls.append({"name": name, "args": args})
                    output = await execute(name, args)
                    messages.append({"role": "tool", "tool_call_id": call["id"], "content": output})
        ep.error = f"stopped after {max_turns} turns"
        return ep
