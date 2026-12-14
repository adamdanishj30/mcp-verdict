# Head-to-head: other open-source MCP / Python security scanners, pinned, in a sealed image.
# Built with network (to install); every scan runs with --network none.
FROM python:3.12-slim
RUN pip install --no-cache-dir "cisco-ai-mcp-scanner==4.8.8" "bandit==1.9.4" \
 && python -m venv /opt/srv && /opt/srv/bin/pip install --no-cache-dir "mcp>=1.30,<2" \
 && useradd -m scan
USER scan
WORKDIR /work
