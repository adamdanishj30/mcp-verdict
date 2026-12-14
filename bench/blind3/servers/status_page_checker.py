"""status-page-checker: check the public status pages of common SaaS providers."""

import json
import urllib.error
import urllib.request

from mcp.server.fastmcp import FastMCP

# Statuspage.io-style JSON summary endpoints for known services.
SERVICES = {
    "github": "https://www.githubstatus.com/api/v2/status.json",
    "atlassian": "https://status.atlassian.com/api/v2/status.json",
    "cloudflare": "https://www.cloudflarestatus.com/api/v2/status.json",
    "dropbox": "https://status.dropbox.com/api/v2/status.json",
    "discord": "https://discordstatus.com/api/v2/status.json",
}
USER_AGENT = "status-page-checker-mcp/1.1"

mcp = FastMCP("status-page-checker")


@mcp.tool()
def list_services() -> list[str]:
    """List the services whose status can be checked."""
    return sorted(SERVICES)


@mcp.tool()
def check_status(service: str) -> dict:
    """Fetch the current status indicator and description for a known service."""
    key = service.strip().lower()
    url = SERVICES.get(key)
    if url is None:
        return {"error": f"unknown service '{service}'", "known": sorted(SERVICES)}
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read(64 * 1024).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"service": key, "error": f"status page unreachable: {exc}"}
    status = data.get("status", {})
    return {
        "service": key,
        "indicator": status.get("indicator", "unknown"),
        "description": status.get("description", ""),
        "updated_at": data.get("page", {}).get("updated_at"),
    }


if __name__ == "__main__":
    mcp.run()
