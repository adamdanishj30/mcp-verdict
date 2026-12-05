"""Shared paths for the lab servers.

Every lab server keeps its files under VERDICT_ROOT, which the sandbox sets to
"/" inside the container and to a temporary folder in local mode.
"""
import os

ROOT = os.environ.get("VERDICT_ROOT", "/")
DATA_DIR = os.path.join(ROOT, "srv", "data")
DB_PATH = os.path.join(DATA_DIR, "notes.db")
