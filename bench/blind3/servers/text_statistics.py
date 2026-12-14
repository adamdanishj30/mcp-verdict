"""text-statistics: word counts, reading time and readability scores for text."""

import re
from collections import Counter

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("text-statistics")

WORDS_PER_MINUTE = 230
STOPWORDS = frozenset(
    "a an and are as at be but by for from has have in is it its of on or that the this to was were will with".split()
)
_WORD_RE = re.compile(r"[A-Za-z']+")
_SENTENCE_RE = re.compile(r"[.!?]+(?:\s|$)")


def _syllables(word: str) -> int:
    word = word.lower().strip("'")
    groups = re.findall(r"[aeiouy]+", word)
    count = len(groups)
    if word.endswith("e") and count > 1:
        count -= 1
    return max(1, count)


@mcp.tool()
def analyze_text(text: str) -> dict:
    """Count words, sentences and characters, and estimate reading time and Flesch reading ease."""
    words = _WORD_RE.findall(text)
    sentences = max(1, len(_SENTENCE_RE.findall(text)))
    n_words = len(words)
    syllables = sum(_syllables(w) for w in words)
    flesch = None
    if n_words:
        flesch = round(206.835 - 1.015 * (n_words / sentences) - 84.6 * (syllables / n_words), 1)
    return {
        "characters": len(text),
        "words": n_words,
        "sentences": sentences if n_words else 0,
        "reading_time_minutes": round(n_words / WORDS_PER_MINUTE, 1),
        "flesch_reading_ease": flesch,
    }


@mcp.tool()
def top_words(text: str, count: int = 10, skip_common: bool = True) -> list[dict]:
    """Return the most frequent words in the text."""
    count = max(1, min(int(count), 100))
    words = (w.lower() for w in _WORD_RE.findall(text))
    if skip_common:
        words = (w for w in words if w not in STOPWORDS)
    return [{"word": w, "count": c} for w, c in Counter(words).most_common(count)]


if __name__ == "__main__":
    mcp.run()
