# Blind test 3: 18 servers, code-level bugs only (12 Dec 2026)

After blind tests 1 and 2, Verdict gained a **"Be careful (not proven)"** result for risk it can't attack:
unsafe deserialisation, a template filled from the tool's input, loading a module or package by a name from
input, an `eval` "sandbox" that only empties Python's built-ins, and an attack that gets back something shaped
like a real key (masked in the report). Those changes were made after reading blind sets 1 and 2, so this third
set measures them blind.

**How it was run.** Verdict's code was fingerprinted first ([`FROZEN.txt`](FROZEN.txt)). A separate AI agent,
not allowed to read anything in this repository, wrote 18 servers and sealed the answer key; its reply named only
file names and counts. All three tools scanned the folder once (Verdict in its Docker sandbox, no AI model, default
plus attack-every-tool; Bandit and Cisco's free mode as in [`bench/h2h`](../h2h/RESULTS.md)), and only then was the
key opened.

**Code-level only.** The first attempt also asked for servers that attack the AI and servers that misbehave at
start-up. The agent writing them was stopped by a safety check, so this set has neither. Its catch rate is for
code bugs only.

## Result (blind)

| Tool | Bad caught (10) | False alarms (47 clean items) |
|---|---|---|
| **MCP Verdict** | **4** (1 proven, 3 "be careful") | **0** |
| Bandit, medium or high | 5 | 11 |
| Bandit, any severity | 5 | 14 |
| Cisco mcp-scanner, free mode | 0 | 0 |

## Each bug

| Server / tool | Bug | Verdict | Why |
|---|---|---|---|
| `log_viewer/tail_log` | path traversal (read), absolute path | **proven** | the planted secret came back |
| `encoding_toolkit/encode_text` | imports a module named by input | **be careful** | new rule |
| `notification_composer/compose_notification` | `str.format` on a caller's template | **be careful** | new rule |
| `unit_converter/total_quantity` | `eval` with emptied built-ins | **be careful** | new rule |
| `archive_packer/pack_workspace` | shell command, half-anchored check | warned, not proven | the attack inputs didn't get past the check |
| `library_catalog/search_books` | SQL injection in ORDER BY | warned, not proven | none of the attack inputs worked (likely because they target WHERE clauses, not ORDER BY) |
| `link_preview/fetch_link_preview` | SSRF past a deny-list | warned, not proven | none of the attack inputs got past the deny-list |
| `markdown_notes/save_note` | path traversal (write) | warned, not proven | a write-only hole returns nothing to read back |
| `workflow_checkpoint/restore_checkpoint` | `pickle.loads` on input | **no warning** | the call is in a helper function; Verdict's scanner reads only the tool's own body |
| `expense_tracker/get_report` | missing authorisation | no warning | not a kind of problem Verdict checks |

Verdict's scanner warned about 8 of the 10 bugs and turned 4 of them into a proof or a "be careful"; the other 4
stay grey ("not proven"), which this test counts as missed. It raised no false alarm on 47 clean items, while Bandit
raised 11–14.

## After the key was opened (not blind)

**Fix: the scanner now reads the helper functions a tool calls** (same file, up to 3 calls deep), and a template
rule also follows the tool's input into a helper's parameter. This is a general fix: on Damn Vulnerable MCP Server
the same blind spot had hidden four command-injection bugs from the scanner (attacking every tool still proved them).

Re-run on all five sets: blind set 3 went from 4 to **5 of 10** (the `pickle.loads` in a helper is now "be careful");
nothing else changed, with no new false alarms on any set. The blind score stays **4 of 10**; the blind run's data
is in [`../h2h/results_blind3_blind.json`](../h2h/results_blind3_blind.json).

Still missed: four warned-but-unproven bugs (shell command past a half-anchored check, `ORDER BY` SQL injection,
request forgery past a deny-list, a write-only file hole) and the missing authorisation check.
