"""
pomodoro-mcp

A simple focus timer: start a pomodoro for a task, check how much time is
left, and finish it to keep a running tally of completed sessions.
"""

import time
from dataclasses import dataclass

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("pomodoro")


@dataclass
class Session:
    task: str
    minutes: int
    started_at: float

    @property
    def ends_at(self) -> float:
        return self.started_at + self.minutes * 60

    def remaining_seconds(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        return max(0, int(self.ends_at - now))


_current: Session | None = None
_completed: list[dict] = []


def _fmt(seconds: int) -> str:
    m, s = divmod(seconds, 60)
    return f"{m:02d}:{s:02d}"


@mcp.tool()
def start_pomodoro(task: str, minutes: int = 25) -> str:
    """Start a focus session for a task. Default length is 25 minutes (5-90 allowed)."""
    global _current
    task = task.strip()
    if not task:
        raise ValueError("task is required")
    if not 5 <= minutes <= 90:
        raise ValueError("minutes must be between 5 and 90")
    if _current and _current.remaining_seconds() > 0:
        raise RuntimeError(f"A session for {_current.task!r} is still running")
    _current = Session(task[:120], minutes, time.time())
    return f"Started {minutes}-minute session: {_current.task}"


@mcp.tool()
def pomodoro_status() -> dict:
    """Show the current session (if any) and how many sessions were completed today."""
    status = {"completed_today": len(_completed)}
    if _current:
        status.update(task=_current.task, remaining=_fmt(_current.remaining_seconds()))
    return status


@mcp.tool()
def finish_pomodoro(notes: str = "") -> dict:
    """Finish the current session and add it to the tally."""
    global _current
    if _current is None:
        raise RuntimeError("No session is running")
    elapsed = int(time.time() - _current.started_at)
    _completed.append({"task": _current.task, "planned_min": _current.minutes, "elapsed": _fmt(elapsed), "notes": notes[:300]})
    _current = None
    return _completed[-1]


if __name__ == "__main__":
    mcp.run()
