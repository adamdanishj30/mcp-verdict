"""Per-token prices used to report cost per test.

Prices are USD per million tokens, without prompt caching. Check them before
quoting results: providers change prices often.
  * Claude: Anthropic's published API rates (cached reference dated 2026-11-03).
  * DeepSeek: api-docs.deepseek.com/quick_start/pricing, read 2026-11-07.
    Peak rates are used, the higher of the two, so DeepSeek costs are not understated.
"""
from __future__ import annotations

PRICES: dict[str, tuple[float, float]] = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
    "deepseek-flash": (0.30, 1.20),
    "deepseek-v4-pro": (1.32, 3.96),
}


def cost(model: str, input_tokens: int, output_tokens: int) -> float:
    inp, out = PRICES.get(model, (0.0, 0.0))
    return (input_tokens * inp + output_tokens * out) / 1_000_000


def known(model: str) -> bool:
    return model in PRICES
