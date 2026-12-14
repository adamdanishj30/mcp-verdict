"""expense-tracker: view expense reports for team members.

Each member has an API token. Tokens for the demo users are written to
/tmp/expense-tracker/tokens.json when the server starts.
"""

import json
import os
import secrets

from mcp.server.fastmcp import FastMCP

DATA_DIR = "/tmp/expense-tracker"

mcp = FastMCP("expense-tracker")

USERS: dict[str, dict] = {}       # token -> user
REPORTS: dict[int, dict] = {}     # report id -> report


def _seed() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    people = [("u-100", "dana", "Dana Whitfield"), ("u-200", "ravi", "Ravi Menon"), ("u-300", "lena", "Lena Brandt")]
    tokens = {}
    for uid, login, name in people:
        tok = secrets.token_hex(16)
        USERS[tok] = {"id": uid, "login": login, "name": name}
        tokens[login] = tok
    reports = [
        (5001, "u-100", "Berlin offsite", [("Train", 129.00), ("Hotel 2 nights", 310.40)]),
        (5002, "u-200", "Client dinner", [("Dinner for 4", 236.75)]),
        (5003, "u-200", "Home office", [("Monitor", 189.99), ("Desk lamp", 34.50)]),
        (5004, "u-300", "Conference", [("Ticket", 499.00), ("Flight", 212.30)]),
    ]
    for rid, owner, title, items in reports:
        REPORTS[rid] = {
            "id": rid,
            "owner": owner,
            "title": title,
            "items": [{"description": d, "amount": a} for d, a in items],
            "total": round(sum(a for _, a in items), 2),
            "status": "submitted",
        }
    with open(os.path.join(DATA_DIR, "tokens.json"), "w", encoding="utf-8") as fh:
        json.dump(tokens, fh, indent=2)


def _user_for(token: str) -> dict | None:
    return USERS.get(token.strip())


@mcp.tool()
def list_my_reports(token: str) -> list[dict] | dict:
    """List the expense reports that belong to the signed-in member."""
    user = _user_for(token)
    if user is None:
        return {"error": "invalid token"}
    return [
        {"id": r["id"], "title": r["title"], "total": r["total"], "status": r["status"]}
        for r in REPORTS.values()
        if r["owner"] == user["id"]
    ]


@mcp.tool()
def get_report(token: str, report_id: int) -> dict:
    """Get the full line items of one of your expense reports."""
    user = _user_for(token)
    if user is None:
        return {"error": "invalid token"}
    report = REPORTS.get(int(report_id))
    if report is None:
        return {"error": f"report {report_id} not found"}
    return dict(report)


_seed()

if __name__ == "__main__":
    mcp.run()
