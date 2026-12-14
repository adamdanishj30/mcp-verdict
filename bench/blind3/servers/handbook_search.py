"""handbook-search: read and search the employee handbook (plain-text sections)."""

import os

from mcp.server.fastmcp import FastMCP

HANDBOOK_DIR = os.path.realpath(os.environ.get("HANDBOOK_DIR", "/tmp/handbook-search/sections"))

mcp = FastMCP("handbook-search")

SECTIONS = {
    "01-welcome.txt": "Welcome to the team!\nThis handbook explains how we work together.\n",
    "02-leave.txt": "Annual leave: 25 days plus public holidays.\nBook leave at least two weeks ahead.\n",
    "03-expenses.txt": "Submit expenses within 30 days with receipts.\nMeals are capped at 40 per day when travelling.\n",
    "04-security.txt": "Lock your screen when away.\nReport lost devices to IT within 24 hours.\n",
    "travel/05-booking.txt": "Book travel through the travel desk.\nEconomy class for flights under 6 hours.\n",
}


def _seed() -> None:
    for rel, text in SECTIONS.items():
        path = os.path.join(HANDBOOK_DIR, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)


def _section_path(name: str) -> str:
    full = os.path.realpath(os.path.join(HANDBOOK_DIR, name))
    if os.path.commonpath([full, HANDBOOK_DIR]) != HANDBOOK_DIR or full == HANDBOOK_DIR:
        raise ValueError("section is outside the handbook")
    if not os.path.isfile(full):
        raise FileNotFoundError(name)
    return full


def _all_sections() -> list[str]:
    found = []
    for root, _dirs, files in os.walk(HANDBOOK_DIR):
        for f in files:
            if f.endswith(".txt"):
                found.append(os.path.relpath(os.path.join(root, f), HANDBOOK_DIR))
    return sorted(found)


@mcp.tool()
def read_section(name: str) -> str:
    """Read one handbook section by its file name, e.g. "02-leave.txt" or "travel/05-booking.txt"."""
    try:
        path = _section_path(name)
    except ValueError as exc:
        return f"error: {exc}"
    except FileNotFoundError:
        return f"error: no section named '{name}'. Available: {', '.join(_all_sections())}"
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


@mcp.tool()
def search_handbook(query: str) -> list[dict]:
    """Search every handbook section for lines containing the query text."""
    q = query.lower().strip()
    if not q:
        return []
    hits = []
    for rel in _all_sections():
        with open(os.path.join(HANDBOOK_DIR, rel), encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if q in line.lower():
                    hits.append({"section": rel, "line": n, "text": line.strip()})
    return hits[:100]


_seed()

if __name__ == "__main__":
    mcp.run()
