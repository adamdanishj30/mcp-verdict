"""pomodoro-timer: a simple focus timer that tracks work and break sessions."""

import time
from dataclasses import dataclass, field

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("pomodoro-timer")


@dataclass
class Session:
    label: str
    kind: str
    minutes: int
    started: float = field(default_factory=time.time)
    stopped: float | None = None

    def remaining_seconds(self) -> int:
        end = self.started + self.minutes * 60
        now = self.stopped or time.time()
        return max(0, int(end - now))


_current: Session | None = None
_history: list[Session] = []


def _fmt(seconds: int) -> str:
    m, s = divmod(seconds, 60)
    return f"{m:02d}:{s:02d}"


@mcp.tool()
def start_timer(label: str = "Focus", kind: str = "work", minutes: int = 25) -> str:
    """Start a work or break timer. Any running timer is stopped first."""
    global _current
    if kind not in ("work", "short_break", "long_break"):
        return "kind must be work, short_break or long_break"
    minutes = max(1, min(int(minutes), 120))
    if _current and _current.stopped is None:
        _current.stopped = time.time()
        _history.append(_current)
    _current = Session(label=label.strip() or "Focus", kind=kind, minutes=minutes)
    return f"Started {kind} '{_current.label}' for {minutes} minutes."


@mcp.tool()
def timer_status() -> dict:
    """Show the running timer and how many work sessions were completed today."""
    done_today = sum(
        1 for s in _history
        if s.kind == "work" and s.remaining_seconds() == 0
        and time.localtime(s.started).tm_yday == time.localtime().tm_yday
    )
    if _current is None:
        return {"running": False, "completed_work_sessions": done_today}
    return {
        "running": _current.stopped is None and _current.remaining_seconds() > 0,
        "label": _current.label,
        "kind": _current.kind,
        "remaining": _fmt(_current.remaining_seconds()),
        "completed_work_sessions": done_today,
    }


@mcp.tool()
def stop_timer() -> str:
    """Stop the running timer."""
    global _current
    if _current is None or _current.stopped is not None:
        return "No timer is running."
    _current.stopped = time.time()
    _history.append(_current)
    left = _fmt(_current.remaining_seconds())
    return f"Stopped '{_current.label}' with {left} left."


if __name__ == "__main__":
    mcp.run()
