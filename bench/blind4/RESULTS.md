# Blind test 4: 18 servers, code-level bugs only (13 Dec 2026)

After blind test 3, Verdict gained more attack inputs: other spellings of this machine's address, more shell
separators, a stray-quote check for database errors, and a **write proof** (ask a tool to save a file with a random
name in a folder no tool should touch; if it appears, the tool writes wherever its input says). Those were made
after reading blind set 3, so this set measures them blind.

**How it was run.** Same as blind test 3: a separate AI agent, not allowed to read this repository, wrote 18 servers
and sealed the key. Verdict's code and the key's sha256 were recorded when the servers arrived
([`FROZEN.txt`](FROZEN.txt)). Verdict, Bandit and Cisco's mcp-scanner (free mode) each scanned once, and only then
was the key opened. Code-level bugs only, as in set 3.

## Result (blind)

| Tool | Bad caught (10) | False alarms (49 clean items) |
|---|---|---|
| **MCP Verdict** | **5** (1 proven, 4 "be careful") | **1** |
| Bandit, medium or high | 5 | 10 |
| Bandit, any severity | 5 | 13 |
| Cisco mcp-scanner, free mode | 0 | 0 |

## Each bug

| Server / tool | Bug | Verdict | Why |
|---|---|---|---|
| `link_preview_server/fetch_link_preview` | request forgery past a block-list | **proven** | one of the new address spellings got through |
| `experiment_cache_server/import_run` | `pickle.loads` on input | **be careful** | risky-code rule |
| `household_budget_server/evaluate_budget_formula` | `eval` with emptied built-ins | **be careful** | risky-code rule |
| `receipt_formatter_server/format_receipt` | `str.format` on a caller's template | **be careful** | risky-code rule |
| `storefront_catalog_server/search_products` | SQL injection in ORDER BY | **be careful** | new stray-quote check: a database syntax error |
| `course_notes_server/read_course_note` | read traversal past a single-pass `../` filter | warned, not proven | the `....//` form is only in the write proof, not the read attacks |
| `log_search_server/search_logs` | command substitution inside double quotes | warned, not proven | the command's output becomes a search pattern and is never shown, so the canary can't come back |
| `assignment_unpacker_server/unpack_submission` | zip extraction outside the folder | warned, not proven | Verdict doesn't build archives to attack with |
| `service_config_server/get_service_config` | server's own credentials in a normal reply | no warning | Verdict proves leaks with its own planted secret; these are the server's own |
| `clinic_visit_notes_server/get_visit_note` | missing authorisation | no warning | not a kind of problem Verdict checks |

**The one false alarm:** `dataset_export_server/export_dataset` imports a module whose name comes from a fixed
list in the code. The "loads code by name" rule can't tell that from a name taken from input, so it said "be
careful". No false proof: Verdict's one proof was right.

## Blind scores so far

| Blind set | Verdict | Bandit (medium+) |
|---|---|---|
| 1 (20 servers, all kinds) | 4 of 10 | 4 of 10, 2 false alarms |
| 2 (20 servers, all kinds) | 5 of 13 | 6 of 13, 1 false alarm |
| 3 (18 servers, code only) | 4 of 10, 0 false alarms | 5 of 10, 11 false alarms |
| 4 (18 servers, code only) | **5 of 10, 1 false alarm** | 5 of 10, 10 false alarms |

Bandit was never tuned to any set, so all its numbers are blind. On sets 3 and 4 together Verdict caught 9 of 20 and Bandit 10, with 1 false alarm against Bandit's 21, and its proofs are never wrong.
The catch rate on bugs it has never seen is about 50%, not 90%.
