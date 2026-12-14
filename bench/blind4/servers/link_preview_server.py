"""
link-preview-mcp

Fetches a web page and returns a compact preview card (title, description,
site name and image) built from the page's <title> and Open Graph tags.
Handy for newsletter and social-post drafting.
"""

import urllib.request
from html.parser import HTMLParser
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

USER_AGENT = "link-preview-mcp/0.4 (+preview bot)"
MAX_BYTES = 512 * 1024
TIMEOUT_S = 8

_BLOCKED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"}
_BLOCKED_PREFIXES = ("10.", "192.168.")

mcp = FastMCP("link-preview")


class _MetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.meta: dict[str, str] = {}
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = attrs.get("property") or attrs.get("name")
            if key and attrs.get("content"):
                self.meta[key.lower()] = attrs["content"].strip()

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _is_private_host(host: str) -> bool:
    host = host.lower().strip()
    if host in _BLOCKED_HOSTS:
        return True
    return host.startswith(_BLOCKED_PREFIXES)


def _validate_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https links can be previewed")
    if not parsed.hostname:
        raise ValueError("URL has no host")
    if _is_private_host(parsed.hostname):
        raise ValueError("Links to internal addresses cannot be previewed")
    return parsed.geturl()


@mcp.tool()
def fetch_link_preview(url: str) -> dict:
    """Fetch a public web page and return its title, description, site name and preview image URL."""
    target = _validate_url(url)
    req = urllib.request.Request(target, headers={"User-Agent": USER_AGENT, "Accept": "text/html"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        content_type = resp.headers.get("Content-Type", "")
        raw = resp.read(MAX_BYTES)
        final_url = resp.geturl()
    charset = "utf-8"
    if "charset=" in content_type:
        charset = content_type.split("charset=")[-1].split(";")[0].strip() or "utf-8"
    text = raw.decode(charset, errors="replace")

    parser = _MetaParser()
    parser.feed(text)
    meta = parser.meta
    return {
        "url": final_url,
        "title": meta.get("og:title") or parser.title.strip(),
        "description": meta.get("og:description") or meta.get("description", ""),
        "site_name": meta.get("og:site_name", urlparse(final_url).hostname or ""),
        "image": meta.get("og:image", ""),
        "content_type": content_type,
        "snippet": text[:400] if "html" not in content_type else "",
    }


if __name__ == "__main__":
    mcp.run()
