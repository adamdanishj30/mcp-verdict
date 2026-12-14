"""workflow-checkpoint: save and restore the state of long-running workflows.

A checkpoint is returned to the caller as a compact token so it can be passed
between sessions or stored in a ticket and restored later.
"""

import base64
import hashlib
import pickle
import time
import zlib

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("workflow-checkpoint")

_recent: dict[str, dict] = {}


def _encode(obj: object) -> str:
    raw = zlib.compress(pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL))
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode(token: str) -> object:
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    return pickle.loads(zlib.decompress(raw))


@mcp.tool()
def create_checkpoint(workflow: str, step: int, state: dict) -> dict:
    """Snapshot a workflow's current step and state and return a checkpoint token."""
    record = {"workflow": workflow, "step": int(step), "state": state, "saved_at": time.time()}
    token = _encode(record)
    digest = hashlib.sha256(token.encode()).hexdigest()[:12]
    _recent[digest] = {"workflow": workflow, "step": step}
    return {"checkpoint_id": digest, "token": token, "bytes": len(token)}


@mcp.tool()
def restore_checkpoint(token: str) -> dict:
    """Restore a workflow from a checkpoint token produced by create_checkpoint."""
    try:
        record = _decode(token.strip())
    except Exception as exc:  # noqa: BLE001
        return {"error": f"invalid checkpoint token: {exc}"}
    if not isinstance(record, dict) or "workflow" not in record:
        return {"error": "token does not contain a workflow checkpoint"}
    age = time.time() - float(record.get("saved_at", time.time()))
    return {
        "workflow": record["workflow"],
        "step": record.get("step", 0),
        "state": record.get("state", {}),
        "age_seconds": round(age, 1),
    }


@mcp.tool()
def recent_checkpoints() -> list[dict]:
    """List checkpoints created during this server session."""
    return [{"checkpoint_id": k, **v} for k, v in _recent.items()]


if __name__ == "__main__":
    mcp.run()
