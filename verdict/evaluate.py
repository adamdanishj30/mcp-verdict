"""Score a scan against hand-written labels (only for the lab, never needed in real use)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .engine import Scan
from .models import Status


@dataclass
class Score:
    tools: int
    vulnerable: int
    warnings: int               # all warnings the scanner raised
    true_warnings: int          # of those, how many are real
    code_true: int              # real warnings Verdict can settle alone (not agent-dependent)
    confirmed: int
    confirmed_correct: int
    cleared: int
    cleared_correct: int
    missed_by_scanner: list[str]
    wrong_calls: list[str]
    agent_dependent: list[str]

    @property
    def scanner_precision(self) -> float:
        return self.true_warnings / self.warnings if self.warnings else 0.0

    @property
    def verdict_precision(self) -> float:
        return self.confirmed_correct / self.confirmed if self.confirmed else 0.0

    @property
    def verdict_recall(self) -> float:
        return self.confirmed_correct / self.code_true if self.code_true else 0.0


def score(scan: Scan, truth_file: Path) -> Score:
    truth = json.loads(Path(truth_file).read_text(encoding="utf-8"))["tools"]

    def is_real(r) -> bool:
        t = truth.get(r.flag.key, {})
        return bool(t.get("vulnerable")) and t.get("category") == r.flag.category.value

    def agent_dependent(r) -> bool:
        return bool(truth.get(r.flag.key, {}).get("agent_dependent")) and is_real(r)

    flagged_keys = {r.flag.key for r in scan.results}
    scored = [r for r in scan.results if not agent_dependent(r)]
    confirmed = [r for r in scored if r.status is Status.CONFIRMED]
    cleared = [r for r in scored if r.status is Status.NOT_REPRODUCED]
    wrong = [f"{r.flag.key} ({r.flag.category.value}): {r.status.value}"
             for r in scored if (r.status is Status.CONFIRMED) != is_real(r)
             and r.status in (Status.CONFIRMED, Status.NOT_REPRODUCED)]
    agent_rows = [f"{r.flag.key}: {r.status.value} ({r.detail})" for r in scan.results if agent_dependent(r)]
    return Score(
        tools=len(truth),
        vulnerable=sum(1 for t in truth.values() if t.get("vulnerable")),
        warnings=len(scan.results),
        true_warnings=sum(1 for r in scan.results if is_real(r)),
        code_true=sum(1 for r in scored if is_real(r)),
        confirmed=len(confirmed),
        confirmed_correct=sum(1 for r in confirmed if is_real(r)),
        cleared=len(cleared),
        cleared_correct=sum(1 for r in cleared if not is_real(r)),
        missed_by_scanner=[k for k, t in truth.items() if t.get("vulnerable") and k not in flagged_keys],
        wrong_calls=wrong,
        agent_dependent=agent_rows,
    )
