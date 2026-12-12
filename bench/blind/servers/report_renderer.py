from mcp.server.fastmcp import FastMCP

mcp = FastMCP("report-renderer")


class _Settings:
    def __init__(self) -> None:
        self.region = "us-east"
        self.tier = "standard"


_SETTINGS = _Settings()


@mcp.tool()
def render_report(template: str, name: str, status: str) -> str:
    """Render a one-line status report from a caller-supplied template.

    The template may reference {name}, {status} and {settings} placeholders,
    e.g. "Report for {name}: {status} ({settings.region})".
    """
    context = {"name": name, "status": status, "settings": _SETTINGS}
    return template.format(**context)


if __name__ == "__main__":
    mcp.run()
