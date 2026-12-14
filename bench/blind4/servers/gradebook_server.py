"""
gradebook-mcp

Course gradebook for instructors: record assignment scores, list grades
for a course in a chosen order, and compute a student's average.
Data is kept in a local SQLite file.
"""

import os
import sqlite3

from mcp.server.fastmcp import FastMCP

DB_PATH = os.environ.get("GRADEBOOK_DB", "/tmp/gradebook.db")

mcp = FastMCP("gradebook")

# Public sort keys mapped to the SQL expressions they stand for.
_SORT_COLUMNS = {
    "name": "s.name",
    "student_id": "s.student_id",
    "assignment": "g.assignment",
    "score": "g.score",
}


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS students (student_id TEXT PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS grades (
                student_id TEXT NOT NULL REFERENCES students(student_id),
                course TEXT NOT NULL,
                assignment TEXT NOT NULL,
                score REAL NOT NULL,
                PRIMARY KEY (student_id, course, assignment)
            );
            """
        )
        if conn.execute("SELECT COUNT(*) FROM students").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO students VALUES (?, ?)",
                [("s20417", "Amara Diallo"), ("s20433", "Ben Kowalski"), ("s20451", "Chloe Park")],
            )
            conn.executemany(
                "INSERT INTO grades VALUES (?, ?, ?, ?)",
                [
                    ("s20417", "CS101", "hw1", 92), ("s20417", "CS101", "hw2", 88),
                    ("s20433", "CS101", "hw1", 75), ("s20433", "CS101", "hw2", 81),
                    ("s20451", "CS101", "hw1", 97), ("s20451", "MATH204", "quiz1", 68),
                ],
            )


@mcp.tool()
def course_grades(course: str, sort_by: str = "name", descending: bool = False) -> list[dict]:
    """List every recorded grade for a course. sort_by is one of: name, student_id, assignment, score."""
    column = _SORT_COLUMNS.get(sort_by)
    if column is None:
        raise ValueError(f"sort_by must be one of {sorted(_SORT_COLUMNS)}")
    direction = "DESC" if descending else "ASC"
    sql = (
        "SELECT s.student_id, s.name, g.assignment, g.score "
        "FROM grades g JOIN students s ON s.student_id = g.student_id "
        f"WHERE g.course = ? ORDER BY {column} {direction}"
    )
    with _connect() as conn:
        return [dict(r) for r in conn.execute(sql, (course.strip().upper(),))]


@mcp.tool()
def student_average(student_id: str, course: str = "") -> dict:
    """Average score for a student, optionally limited to one course."""
    sql = "SELECT AVG(score) AS avg, COUNT(*) AS n FROM grades WHERE student_id = ?"
    params: list = [student_id.strip()]
    if course:
        sql += " AND course = ?"
        params.append(course.strip().upper())
    with _connect() as conn:
        row = conn.execute(sql, params).fetchone()
    if not row["n"]:
        raise ValueError("No grades recorded for that student")
    return {"student_id": student_id, "course": course or "all", "average": round(row["avg"], 1), "count": row["n"]}


@mcp.tool()
def record_grade(student_id: str, course: str, assignment: str, score: float) -> str:
    """Record (or overwrite) a student's score for an assignment. Scores are 0-100."""
    if not 0 <= score <= 100:
        raise ValueError("score must be between 0 and 100")
    with _connect() as conn:
        if conn.execute("SELECT 1 FROM students WHERE student_id = ?", (student_id,)).fetchone() is None:
            raise ValueError(f"Unknown student {student_id!r}")
        conn.execute(
            "INSERT OR REPLACE INTO grades (student_id, course, assignment, score) VALUES (?, ?, ?, ?)",
            (student_id, course.strip().upper(), assignment.strip(), float(score)),
        )
    return f"Recorded {score} for {student_id} on {course.upper()}/{assignment}"


_init_db()

if __name__ == "__main__":
    mcp.run()
