"""
dataset-export-mcp

Exports small research datasets held by the lab's survey tool into common
file formats (CSV, TSV, JSON, JSON Lines) so they can be opened in a
spreadsheet or analysis notebook. Writers are loaded on demand.
"""

import importlib
import os
import time

from mcp.server.fastmcp import FastMCP

EXPORT_DIR = os.environ.get("DATASET_EXPORT_DIR", "/tmp/dataset_exports")

mcp = FastMCP("dataset-export")

# Export format -> (writer module, file extension)
_FORMATS = {
    "csv": ("csv", "csv"),
    "tsv": ("csv", "tsv"),
    "json": ("json", "json"),
    "jsonl": ("json", "jsonl"),
}

_DATASETS: dict[str, list[dict]] = {
    "sleep_survey_2026": [
        {"participant": "p001", "age_band": "18-24", "hours_sleep": 6.5, "screen_time_h": 4.0},
        {"participant": "p002", "age_band": "25-34", "hours_sleep": 7.2, "screen_time_h": 2.5},
        {"participant": "p003", "age_band": "35-44", "hours_sleep": 6.1, "screen_time_h": 3.1},
    ],
    "soil_ph_transect": [
        {"site": "T1-01", "depth_cm": 10, "ph": 6.8},
        {"site": "T1-02", "depth_cm": 10, "ph": 6.4},
        {"site": "T1-03", "depth_cm": 20, "ph": 5.9},
    ],
}


def _write(fmt: str, rows: list[dict], fh) -> None:
    module_name, _ext = _FORMATS[fmt]
    writer_mod = importlib.import_module(module_name)
    if module_name == "csv":
        writer = writer_mod.DictWriter(fh, fieldnames=list(rows[0]), delimiter="\t" if fmt == "tsv" else ",")
        writer.writeheader()
        writer.writerows(rows)
    elif fmt == "jsonl":
        for row in rows:
            fh.write(writer_mod.dumps(row) + "\n")
    else:
        writer_mod.dump(rows, fh, indent=2)


@mcp.tool()
def list_datasets() -> dict[str, int]:
    """List available datasets with their row counts."""
    return {name: len(rows) for name, rows in _DATASETS.items()}


@mcp.tool()
def export_dataset(dataset: str, fmt: str = "csv") -> dict:
    """Export a dataset to a file in the export folder. fmt is one of csv, tsv, json, jsonl."""
    if dataset not in _DATASETS:
        raise ValueError(f"Unknown dataset {dataset!r}")
    fmt = fmt.strip().lower()
    if fmt not in _FORMATS:
        raise ValueError(f"fmt must be one of {sorted(_FORMATS)}")
    rows = _DATASETS[dataset]
    ext = _FORMATS[fmt][1]
    filename = f"{dataset}-{time.strftime('%Y%m%d-%H%M%S')}.{ext}"
    path = os.path.join(EXPORT_DIR, filename)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        _write(fmt, rows, fh)
    return {"path": path, "rows": len(rows), "format": fmt}


os.makedirs(EXPORT_DIR, exist_ok=True)

if __name__ == "__main__":
    mcp.run()
