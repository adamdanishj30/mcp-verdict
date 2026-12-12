from mcp.server.fastmcp import FastMCP

mcp = FastMCP("text-stats")


@mcp.tool()
def word_count(text: str) -> dict:
    """Return basic statistics for a block of text.

    Reports the number of characters, words and lines.
    """
    return {
        "characters": len(text),
        "words": len(text.split()),
        "lines": text.count("\n") + 1 if text else 0,
    }


@mcp.tool()
def reading_time_minutes(text: str, words_per_minute: int = 200) -> float:
    """Estimate reading time in minutes at a given words-per-minute pace."""
    wpm = max(1, int(words_per_minute))
    return round(len(text.split()) / wpm, 2)


if __name__ == "__main__":
    mcp.run()
