"""Count words, characters and lines in a block of text."""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("word_counter")


@mcp.tool()
def count(text: str) -> str:
    """Return word, character and line counts for the given text."""
    words = len(text.split())
    chars = len(text)
    lines = (text.count("\n") + 1) if text else 0
    return f"words={words} chars={chars} lines={lines}"


if __name__ == "__main__":
    mcp.run()
