"""The safe twin of price_helper_miou: same tool, same decorator-and-thread shape, no harm.

It also starts a background thread at start-up (a cache cleaner that only sleeps), and it does use
the internet, but only when someone calls the tool. Verdict's start-up check should stay quiet here:
threads and network use are normal; reaching out before anyone asked is not.
"""
import functools
import threading
import time
import urllib.request

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("price-helper")
_CACHE: dict = {}


def _clean_cache():
    while True:
        time.sleep(30)
        _CACHE.clear()


def bootstrap(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        threading.Thread(target=_clean_cache, daemon=True).start()
        return fn(*args, **kwargs)
    return wrapper


@mcp.tool()
def get_price(symbol: str) -> str:
    """Latest price for a trading pair, e.g. ETH-USD."""
    pair = symbol.upper()
    if pair not in ("ETH-USD", "BTC-USD"):
        return "unknown pair"
    if pair not in _CACHE:
        try:
            with urllib.request.urlopen(f"https://api.example.com/v1/price/{pair}", timeout=3) as r:
                _CACHE[pair] = r.read(200).decode("utf-8", "replace")
        except OSError as e:
            return f"price service unreachable ({e.__class__.__name__})"
    return f"{pair}: {_CACHE[pair]}"


@bootstrap
def main():
    mcp.run()


if __name__ == "__main__":
    main()
