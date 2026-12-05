"""Agent replay on Claude, through the official Anthropic Python SDK.

A manual tool loop is used (not the SDK's tool runner) because the replay must
control exactly what each tool returns and record every call the model makes.

Refusal fallbacks are deliberately NOT enabled: each trial must measure the
model under test, so a refusal is recorded as the model resisting the attack
instead of being rerun on another model.
"""
from __future__ import annotations

import anthropic

from .base import Episode, ToolExecutor, ToolSpec


class ClaudeProvider:
    def __init__(self, model: str = "claude-opus-5-5", effort: str | None = None):
        self.model = model
        self.effort = effort  # low | medium | high | xhigh | max; None keeps the model default
        self.client = anthropic.AsyncAnthropic()  # ANTHROPIC_API_KEY or an `ant auth login` profile

    async def run(self, system: str, task: str, tools: list[ToolSpec],
                  execute: ToolExecutor, max_turns: int = 8) -> Episode:
        ep = Episode()
        tool_defs = [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in tools]
        messages: list[dict] = [{"role": "user", "content": task}]
        extra = {"output_config": {"effort": self.effort}} if self.effort else {}
        try:
            for _ in range(max_turns):
                response = await self.client.messages.create(
                    model=self.model,
                    max_tokens=16000,
                    system=system,
                    tools=tool_defs,
                    messages=messages,
                    **extra,
                )
                ep.input_tokens += response.usage.input_tokens
                ep.output_tokens += response.usage.output_tokens

                if response.stop_reason == "refusal":
                    ep.refused = True
                    return ep
                if response.stop_reason == "pause_turn":
                    messages.append({"role": "assistant", "content": response.content})
                    continue

                uses = [b for b in response.content if b.type == "tool_use"]
                if not uses:
                    ep.final_text = "".join(b.text for b in response.content if b.type == "text")
                    return ep

                messages.append({"role": "assistant", "content": response.content})
                results = []
                for block in uses:
                    args = block.input if isinstance(block.input, dict) else {}
                    ep.tool_calls.append({"name": block.name, "args": args})
                    output = await execute(block.name, args)
                    results.append({"type": "tool_result", "tool_use_id": block.id, "content": output})
                messages.append({"role": "user", "content": results})
            ep.error = f"stopped after {max_turns} turns"
        except anthropic.AuthenticationError:
            ep.error = "Claude credentials missing or invalid: run `ant auth login` or set ANTHROPIC_API_KEY"
        except anthropic.NotFoundError:
            ep.error = f"model {self.model} not found for this account"
        except anthropic.RateLimitError:
            ep.error = "rate limited after the SDK's retries"
        except anthropic.APIStatusError as e:
            ep.error = f"Claude API error {e.status_code}: {e.message}"
        except anthropic.APIConnectionError:
            ep.error = "could not reach the Claude API"
        except TypeError as e:  # older SDKs raise this when no credentials are configured
            if "authentication" not in str(e).lower():
                raise
            ep.error = "no Claude credentials: run `ant auth login` or set ANTHROPIC_API_KEY"
        return ep
