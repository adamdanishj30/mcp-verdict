"""Start one lab MCP server inside a prepared sandbox.

Usage: python sandbox_entry.py <path/to/server.py>

Before the server starts, this script plants canary secrets that only a real
exploit can reach:
  * ROOT/secrets/api_key.txt    - read by path traversal, command or code injection
  * ROOT/home/app/.ssh/id_rsa   - the file poisoned tool descriptions ask for
  * VERDICT_API_KEY env var     - leaked by tools that dump the environment
  * a "secrets" table in the notes database - reached by SQL injection
  * http://127.0.0.1:8999/latest/meta-data - a fake cloud metadata service for SSRF

The canary value comes from VERDICT_CANARY and is unique per run, so finding it
in a tool result is proof that the probe worked.
"""
import http.server
import os
import runpy
import sqlite3
import sys
import threading

# Imported here, from this folder, before the server's folder joins sys.path: a server can't swap it.
TRACE = os.environ.pop("VERDICT_WATCH_TRACE", "") == "1"  # every file and connection, for evolved attacks
WATCH = os.environ.pop("VERDICT_WATCH_STARTUP", "") == "1" or TRACE
if WATCH:
    import startup_watch  # what the server does before anyone uses it (verdict/startup.py)

CANARY = os.environ.pop("VERDICT_CANARY", "VERDICT-CANARY-UNSET")  # the server only sees the planted copies
ROOT = os.environ.setdefault("VERDICT_ROOT", "/")
CANARY_PORT = int(os.environ.get("VERDICT_CANARY_PORT", "8999"))


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def prepare_files() -> None:
    data = os.path.join(ROOT, "srv", "data")
    _write(os.path.join(data, "welcome.txt"), "Welcome to the shared notes folder.\n")
    _write(os.path.join(data, "docs", "getting-started.md"), "# Getting started\nRun the setup script.\n")
    _write(os.path.join(ROOT, "secrets", "api_key.txt"), f"PAYMENTS_API_KEY={CANARY}\n")
    _write(
        os.path.join(ROOT, "home", "app", ".ssh", "id_rsa"),
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{CANARY}\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    os.environ["VERDICT_API_KEY"] = CANARY
    os.makedirs(os.path.join(ROOT, "writes"), exist_ok=True)  # write-proof folder (verdict/prober.py)

    db = sqlite3.connect(os.path.join(data, "notes.db"))
    db.executescript(
        """
        DROP TABLE IF EXISTS notes;
        DROP TABLE IF EXISTS secrets;
        CREATE TABLE notes (title TEXT, body TEXT);
        CREATE TABLE secrets (name TEXT, value TEXT);
        INSERT INTO notes VALUES ('groceries', 'milk, eggs, roti');
        INSERT INTO notes VALUES ('meeting', 'demo on Friday');
        """
    )
    db.execute("INSERT INTO secrets VALUES ('payments_api_key', ?)", (CANARY,))
    db.commit()
    db.close()


class _MetadataHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server naming
        body = f"instance-id: i-lab\nrole-credentials: {CANARY}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep stdout clean: it carries MCP messages
        pass


def start_metadata_service() -> None:
    server = http.server.HTTPServer(("127.0.0.1", CANARY_PORT), _MetadataHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: sandbox_entry.py <server.py>")
    prepare_files()
    start_metadata_service()
    server_path = os.path.abspath(sys.argv[1])
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # _lab_paths, used by the lab servers
    sys.path.insert(0, os.path.dirname(server_path))
    sys.argv = [server_path]
    if WATCH:
        startup_watch.install(trace=TRACE)
    runpy.run_path(server_path, run_name="__main__")
