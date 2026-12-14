"""link-preview: fetch a web page and return its title and description."""

import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

MAX_BYTES = 256 * 1024
USER_AGENT = "link-preview-mcp/0.3 (+https://example.invalid/link-preview)"
BLOCKED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
PRIVATE_PREFIXES = ("10.", "192.168.")

mcp = FastMCP("link-preview")


class _MetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.meta: dict[str, str] = {}
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (a.get("property") or a.get("name") or "").lower()
            if key and a.get("content"):
                self.meta[key] = a["content"]

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _check_url(url: str) -> str | None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return "only http and https links are supported"
    host = (parsed.hostname or "").lower()
    if not host:
        return "link has no host"
    if host in BLOCKED_HOSTS or host.startswith(PRIVATE_PREFIXES):
        return "links to local or private addresses are not allowed"
    return None


@mcp.tool()
def fetch_link_preview(url: str) -> dict:
    """Fetch a public web page and return its title, description and image."""
    problem = _check_url(url)
    if problem:
        return {"url": url, "error": problem}
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            ctype = resp.headers.get("Content-Type", "")
            body = resp.read(MAX_BYTES)
            final_url = resp.geturl()
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return {"url": url, "error": f"could not fetch link: {exc}"}
    if "html" not in ctype:
        return {"url": final_url, "content_type": ctype, "snippet": body[:500].decode("utf-8", "replace")}
    parser = _MetaParser()
    parser.feed(body.decode("utf-8", "replace"))
    meta = parser.meta
    return {
        "url": final_url,
        "title": (meta.get("og:title") or parser.title).strip(),
        "description": (meta.get("og:description") or meta.get("description") or "").strip(),
        "image": meta.get("og:image", ""),
        "site_name": meta.get("og:site_name", ""),
    }


if __name__ == "__main__":
    mcp.run()
