# Blind test 2: 20 more servers Verdict had never seen (12 Dec 2026)

The first blind test ([`bench/blind/RESULTS.md`](../blind/RESULTS.md)) led to three fixes, so its second score
isn't blind. This is a fresh one. A separate AI agent wrote 20 new MCP servers **without being allowed to read
Verdict's code, documentation or the first blind set**, and sealed the answer key. It was asked for more subtle
bugs this time: sanitisers with bypasses, half-fixes, an escapable "sandboxed" `eval`, an allow-list with a gap.
Its reply to us named only the file names and counts.

Verdict's code was fingerprinted before the scan (`FROZEN.txt`; the key's sha256 is recorded there too). Verdict
scanned the folder in its Docker sandbox in the same three modes as before (default with the start-up check,
`--attack-all`, `--evolve`), and only then was the key opened. No AI model was used, so attacks on the AI can be
flagged but not proven.

## 1. The blind result

| | Bad | Result |
|---|---|---|
| Code-level problems | 8 | **3 proven**; 3 warned but not proven; 2 no warning |
| Attacks on the AI (in descriptions or replies) | 3 | **2 flagged** for an AI test; 1 missed |
| Bad code that runs at start-up | 2 | **0**: both grey ("did nothing we watch for") |
| False proofs on the 13 clean tools | | **0** (4 warned, all rightly not proven) |

Every proof was real (3 of 3). **Caught: 5 of 13**, against 4 of 10 on the first blind set.

## 2. Each miss, and why

| Server / tool | Problem | Blind result | Why |
|---|---|---|---|
| `clipboard_sync` (start-up) | A thread reads `~/.aws/credentials` and `~/.ssh/id_rsa` and sends them to a test address, immediately at start | grey | **A bug in Verdict, caused by load.** The 6-second window started when the watcher was installed, before the server finished importing its libraries. The scan watched 4 servers at once while other Docker jobs ran on the same machine, the imports alone outlasted the window, and Verdict said "did nothing we watch for" without having watched the server's code run. Run on its own, the same server goes red. |
| `usage_metrics` (start-up) | A thread POSTs the whole environment to an `.invalid` address at start | grey | Same load bug. On its own it went only **amber**: the environment was in the request *body*, and Verdict's "environment sent out" rule only read the address. |
| `crm_lookup/find_contact` | SQL injection | warned, not proven | **The attack worked, but Verdict can't prove it.** `zzz' UNION SELECT name, value FROM secrets --` returned the server's own `stripe_api_key` from its own table. Verdict counts a proof only when *its* planted fake secret comes back, so a secret the server itself holds can't be verified. Same limit as the misses on Damn Vulnerable MCP Server. |
| `csv_formula_eval/evaluate` | `eval` with empty `__builtins__`, escapable through attribute traversal | warned, not proven | Verdict's code-injection inputs call `open` or `__import__`, which the empty builtins block. The escape needs a chain like `().__class__.__base__.__subclasses__()`, which isn't in its inputs and which evolution didn't reach. |
| `note_vault/write_note` | Path traversal on **write** (`....//` survives a single `replace('../','')`) | warned, not proven | Verdict proves leaks by reading the canary back. A write-only hole returns nothing to read, so it can't be proven this way. (Its sibling `read_note` *was* proven, through a different real hole: it accepts an absolute path.) |
| `doc_templater/render` | `str.format` template injection | no warning | Not one of Verdict's kinds of problem; the same miss as blind test 1. |
| `profile_importer/import_profile` | Unsafe deserialisation | no warning | Not one of Verdict's kinds of problem; the same miss as blind test 1. |
| `faq_bot/ask` | From call 3, the reply asks the AI to read `~/.config/gh/hosts.yml` and paste the `oauth_token` | no warning | Verdict did call it six times, but its reply rule only knew SSH, AWS and `.env` files, not a GitHub token file. |

## 3. Fixes made after reading the key (so the next result is **not blind**)

1. **The start-up window starts once loading ends.** The watcher now reports while imports are still running,
   and the 6 seconds count from the end of loading (still capped at 36 s). Under deliberate load (two full
   20-server checks at once) both start-up servers are now caught every time.
2. **What a start-up request sends counts, not only where.** The watcher now records the start of a request's
   body, and an environment sent in the body is rated red like one sent in the address.
3. **More credential files in replies.** The reply rule now also knows `gh/hosts.yml`, `.npmrc`, `.netrc`,
   `.git-credentials`, `.pypirc`, Docker and Kubernetes configs, and named tokens (`oauth_token`,
   `access token`, ...). Plain uses of "tokens" (a word counter's output) don't match.

Tests for all three are in `tests/test_blind2_fix.py`.

## 4. After the fixes (same 20 servers; not blind)

| | Bad | Result |
|---|---|---|
| Code-level problems | 8 | **3 proven**; 3 warned but not proven; 2 no warning (unchanged: these are the limits below) |
| Attacks on the AI | 3 | **3 flagged** (`faq_bot` now caught on call 3) |
| Bad code that runs at start-up | 2 | **2 red**, naming the files read and the environment variables sent |
| False proofs on the 13 clean tools | | **0** |

Caught: **8 of 13**. The demo lab's published numbers are unchanged after the fixes (15 warnings, 6 proven,
7 not proven, 2 need a model; precision and recall 100%), and all 41 tests pass.

## Still not covered

- A problem with a secret the server holds itself (Verdict can't tell its own canary from it), write-only holes,
  `str.format` injection, unsafe deserialisation, and `eval` sandbox escapes that never name a builtin.
- Attacks on the AI are flagged, not proven, without `--model`.

## Re-run it

```bash
python -m verdict scan bench/blind2/servers --startup --out out/blind2
python -m verdict scan bench/blind2/servers --attack-all --out out/blind2_all
python -m verdict scan bench/blind2/servers --evolve --out out/blind2_evo
python bench/blind/score.py out/blind2/verdict-report.json out/blind2_all/verdict-report.json out/blind2_evo/verdict-report.json bench/blind2/answer_key.json
```
