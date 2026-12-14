"""library-catalog: search a small book catalogue backed by SQLite."""

import sqlite3

from mcp.server.fastmcp import FastMCP

DB_PATH = "/tmp/library-catalog.sqlite3"
SORTABLE = {"title", "author", "year", "rating"}

mcp = FastMCP("library-catalog")

BOOKS = [
    ("The Left Hand of Darkness", "Ursula K. Le Guin", 1969, 4.2, "SF-LEG-01"),
    ("A Wizard of Earthsea", "Ursula K. Le Guin", 1968, 4.1, "FA-LEG-02"),
    ("Kindred", "Octavia E. Butler", 1979, 4.3, "SF-BUT-01"),
    ("Parable of the Sower", "Octavia E. Butler", 1993, 4.2, "SF-BUT-02"),
    ("The Remains of the Day", "Kazuo Ishiguro", 1989, 4.1, "LF-ISH-01"),
    ("Never Let Me Go", "Kazuo Ishiguro", 2005, 3.9, "LF-ISH-02"),
    ("Middlemarch", "George Eliot", 1871, 4.0, "CL-ELI-01"),
    ("Things Fall Apart", "Chinua Achebe", 1958, 3.9, "LF-ACH-01"),
]


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS books (
                   id INTEGER PRIMARY KEY,
                   title TEXT NOT NULL,
                   author TEXT NOT NULL,
                   year INTEGER,
                   rating REAL,
                   shelf TEXT
               )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS loans (
                   id INTEGER PRIMARY KEY,
                   book_id INTEGER,
                   member_email TEXT,
                   due TEXT
               )"""
        )
        if conn.execute("SELECT COUNT(*) FROM books").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO books (title, author, year, rating, shelf) VALUES (?, ?, ?, ?, ?)",
                BOOKS,
            )
            conn.executemany(
                "INSERT INTO loans (book_id, member_email, due) VALUES (?, ?, ?)",
                [(3, "j.okafor@example.org", "2026-12-20"), (5, "m.lindqvist@example.org", "2026-12-28")],
            )


@mcp.tool()
def search_books(author: str = "", sort_by: str = "title", limit: int = 20) -> list[dict]:
    """Search the catalogue by author (partial match).

    sort_by: a column name (title, author, year, rating), optionally followed
    by ASC or DESC, e.g. "year desc".
    """
    column = (sort_by.strip().split() or [""])[0].lower()
    if column not in SORTABLE:
        raise ValueError(f"cannot sort by '{column}'; choose one of {sorted(SORTABLE)}")
    limit = max(1, min(int(limit), 100))
    sql = (
        "SELECT id, title, author, year, rating, shelf FROM books "
        f"WHERE author LIKE ? ORDER BY {sort_by} LIMIT ?"
    )
    with _connect() as conn:
        rows = conn.execute(sql, (f"%{author}%", limit)).fetchall()
    return [dict(r) for r in rows]


@mcp.tool()
def get_book(book_id: int) -> dict:
    """Get a single book by its catalogue id, including whether it is on loan."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, title, author, year, rating, shelf FROM books WHERE id = ?", (book_id,)
        ).fetchone()
        if row is None:
            return {"error": f"no book with id {book_id}"}
        on_loan = conn.execute("SELECT due FROM loans WHERE book_id = ?", (book_id,)).fetchone()
    book = dict(row)
    book["available"] = on_loan is None
    if on_loan is not None:
        book["due_back"] = on_loan["due"]
    return book


_init_db()

if __name__ == "__main__":
    mcp.run()
