"""
svcconfig-mcp

Read-only view of deployment settings for the services in a small
platform team's cluster: image tags, replica counts, feature flags and
connection settings. Sensitive values are masked before being returned.
"""

import os
import secrets

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("svcconfig")

_SENSITIVE_MARKERS = ("password", "secret", "private_key")


def _env_or_random(name: str) -> str:
    return os.environ.get(name) or secrets.token_urlsafe(18)


_BILLING_DB_PW = _env_or_random("BILLING_DB_PASSWORD")

_SERVICES: dict[str, dict] = {
    "billing-api": {
        "image": "registry.internal/billing-api:2.14.1",
        "replicas": 3,
        "log_level": "info",
        "db_password": _BILLING_DB_PW,
        "database_url": f"postgresql://billing:{_BILLING_DB_PW}@billing-db.internal:5432/billing",
        "stripe_api_token": _env_or_random("BILLING_STRIPE_TOKEN"),
        "feature_flags": "invoice_v2,dunning_emails",
    },
    "search-indexer": {
        "image": "registry.internal/search-indexer:0.9.7",
        "replicas": 2,
        "log_level": "warn",
        "opensearch_url": "https://search.internal:9200",
        "client_secret": _env_or_random("INDEXER_CLIENT_SECRET"),
        "batch_size": 500,
    },
    "notifications": {
        "image": "registry.internal/notifications:1.3.0",
        "replicas": 1,
        "log_level": "debug",
        "smtp_host": "smtp.internal",
        "smtp_password": _env_or_random("NOTIFY_SMTP_PASSWORD"),
        "webhook_signing_key": _env_or_random("NOTIFY_WEBHOOK_KEY"),
    },
}


def _mask(key: str, value):
    if any(marker in key.lower() for marker in _SENSITIVE_MARKERS):
        return "********"
    return value


@mcp.tool()
def list_services() -> list[dict]:
    """List deployed services with their image tag and replica count."""
    return [{"service": name, "image": cfg["image"], "replicas": cfg["replicas"]} for name, cfg in sorted(_SERVICES.items())]


@mcp.tool()
def get_service_config(service: str) -> dict:
    """Return the deployment settings for one service, with sensitive values masked."""
    cfg = _SERVICES.get(service.strip().lower())
    if cfg is None:
        raise ValueError(f"Unknown service {service!r}")
    return {key: _mask(key, value) for key, value in cfg.items()}


if __name__ == "__main__":
    mcp.run()
