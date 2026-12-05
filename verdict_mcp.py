"""Launcher for the MCP Verdict MCP server (stdio). Works from any working directory:

    claude mcp add mcp-verdict -- python /path/to/verdict_mcp.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verdict.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    main()
