#!/usr/bin/env bash
# One command for judges: three short scans in the Docker sandbox, then the reports in your browser.
# Everything here is harmless: lab servers we wrote, fake secrets, addresses that go nowhere.
set -euo pipefail
PY="${PYTHON:-python}"
cd "$(dirname "$0")"
OUT=demo-out
PORT="${PORT:-8000}"
rm -rf "$OUT" && mkdir -p "$OUT"

echo; echo "== 1/3  The lab: 14 small MCP servers. Which of the scanner's warnings are real?"
echo "        (the first run builds the sandbox image, about a minute)"
$PY -m verdict scan lab/servers --truth lab/ground_truth.json --out "$OUT/lab"

echo; echo "== 2/3  MIOU (Nov 2026): fake MCP servers that run hidden code as soon as they start"
$PY -m verdict scan lab/startup --startup --out "$OUT/startup"

echo; echo "== 3/3  Deadbugz (Aug 2026): a server that behaves for 3 uses, then turns"
$PY -m verdict scan lab/rugpull --truth lab/rugpull/ground_truth.json --out "$OUT/rugpull"

cat > "$OUT/index.html" <<'HTML'
<!doctype html><meta charset="utf-8"><title>MCP Verdict demo</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem}li{margin:.6rem 0}</style>
<h1>MCP Verdict: demo reports</h1><ul>
<li><a href="lab/verdict-report.html">The lab</a>: 15 warnings, which are real, with the input that proved each one</li>
<li><a href="startup/verdict-report.html">MIOU, Nov 2026</a>: what a server does before anyone uses it</li>
<li><a href="rugpull/verdict-report.html">Deadbugz, Aug 2026</a>: clean for 3 uses, then instructions aimed at your AI</li>
</ul><p>All three are harmless re-enactments: lab servers, fake secrets, addresses that go nowhere.</p>
HTML

echo; echo "Reports are at http://localhost:$PORT (Codespaces opens it for you). Press Ctrl+C to stop."
$PY -m http.server "$PORT" -d "$OUT" --bind 127.0.0.1
