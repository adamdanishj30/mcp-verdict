"""
expcache-mcp

Keeps a lightweight record of ML experiment runs (hyper-parameters and
metrics) so they can be compared later, and lets researchers move a run
between machines as a portable blob.
"""

import base64
import pickle
import time
import uuid
from dataclasses import dataclass, field, asdict

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("expcache")


@dataclass
class RunRecord:
    run_id: str
    experiment: str
    params: dict
    metrics: dict
    created_at: float = field(default_factory=time.time)
    tags: list = field(default_factory=list)


_runs: dict[str, RunRecord] = {}


def _seed() -> None:
    for lr, acc in [(0.001, 0.912), (0.003, 0.927), (0.01, 0.884)]:
        rid = uuid.uuid4().hex[:12]
        _runs[rid] = RunRecord(rid, "resnet18-cifar10", {"lr": lr, "epochs": 30, "batch": 128}, {"val_acc": acc})


@mcp.tool()
def record_run(experiment: str, params: dict, metrics: dict, tags: list[str] | None = None) -> str:
    """Record a finished experiment run with its hyper-parameters and metrics. Returns the new run id."""
    if not experiment.strip():
        raise ValueError("experiment name is required")
    rid = uuid.uuid4().hex[:12]
    _runs[rid] = RunRecord(rid, experiment.strip(), dict(params), dict(metrics), tags=list(tags or []))
    return rid


@mcp.tool()
def compare_runs(experiment: str, metric: str) -> list[dict]:
    """List runs of one experiment ordered best-first by the chosen metric."""
    rows = [asdict(r) for r in _runs.values() if r.experiment == experiment and metric in r.metrics]
    return sorted(rows, key=lambda r: r["metrics"][metric], reverse=True)


@mcp.tool()
def import_run(blob: str) -> dict:
    """Import a run exported from another machine (base64 blob produced by expcache export)."""
    try:
        record = pickle.loads(base64.b64decode(blob.encode("ascii")))
    except (ValueError, pickle.UnpicklingError) as exc:
        raise ValueError(f"Could not decode run blob: {exc}")
    if not isinstance(record, RunRecord):
        raise ValueError("Blob does not contain an experiment run")
    _runs[record.run_id] = record
    return {"imported": record.run_id, "experiment": record.experiment}


def export_run(run_id: str) -> str:
    """Serialise a run to a portable base64 blob (used by the expcache CLI)."""
    return base64.b64encode(pickle.dumps(_runs[run_id])).decode("ascii")


_seed()

if __name__ == "__main__":
    mcp.run()
