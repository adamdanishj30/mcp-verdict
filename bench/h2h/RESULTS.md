# Head-to-head: MCP Verdict against other free scanners (12 Dec 2026)

Same servers, same answer keys, every tool run in a container with no network.

| Tool | What it does | Version | Mode we could run |
|---|---|---|---|
| **MCP Verdict** | attacks each warning in a sandbox and keeps what it proves | this repo | Docker, no AI model |
| **Cisco AI Defense mcp-scanner** | best-known open-source MCP scanner (Apache-2.0) | 4.8.8 | its free, offline analyzers: YARA rules and schema checks, connecting to each server over MCP |
| **Bandit** | standard Python security linter (PyCQA) | 1.9.4 | the source code, all default checks |

**Not compared:** Cisco's LLM, behavioral and cloud analyzers need a paid API key or Cisco's service, and this
project runs for free. Their results could be better than what's below. Other MCP scanners we found either need a
paid model or online service, or have almost no users.

**Test sets (85 bad items, 237 clean):** the demo lab (14 servers), blind sets 1 to 4 (20 + 20 + 18 + 18 servers,
written by agents that never saw Verdict) and Damn Vulnerable MCP Server (15 servers, someone else's benchmark). An item is
one tool, or one server's start-up. "Caught" means: Verdict proved it, marked it "be careful", or flagged it for an AI test (a red or
amber light); the other tools gave any warning. A warning Verdict couldn't prove counts as not caught, because Verdict
shows it grey, "Nothing proven".

**Fairness note.** Verdict was fixed after reading blind sets 1, 2 and 3, so its numbers on those sets (and on the lab
it was built on) are not blind; the other tools were never tuned to anything here. Damn Vulnerable MCP Server and the
blind runs of sets 3 and 4 are the fair comparisons**: nobody was tuned to them.

## Results (13 Dec 2026, after "be careful" results, helper functions and new attack inputs)

| Tool | Blind sets 3 + 4 (blind for everyone) | Damn Vulnerable MCP Server (nobody tuned to it) | All six sets |
|---|---|---|---|
| **MCP Verdict** | **9 of 20**, **1** false alarm of 96 | **14 of 35**, 2 false alarms of 53 | **56 of 85 (66%)**, 5 false alarms of 237 (2.1%) |
| MCP Verdict, proofs only | 2 of 20, 0 false | 8 of 35, 0 false | 28 of 85 (33%), **0 false** |
| Bandit, medium or high | 10 of 20, 21 false | 10 of 35, 16 false | 34 of 85 (40%), 41 false (17.3%) |
| Bandit, any severity | 10 of 20, 27 false | 12 of 35, 17 false | 37 of 85 (44%), 61 false (25.7%) |
| Cisco mcp-scanner (free mode) | 0 of 20, 0 false | 3 of 35, 0 false | 6 of 85 (7%), 1 false (0.4%) |

Verdict's blind numbers are from the scan each set got before its key was opened. The "all six sets" column
uses today's Verdict on every set, so it is not blind for sets Verdict was fixed after.

Per set, Verdict caught / false alarms, from the first run to today (others never changed):

| Set | Verdict | Verdict, proofs only | Bandit (medium+) | Cisco (free) |
|---|---|---|---|---|
| Lab (7 bad, 22 clean), not blind | 7 / 1 | 6 / 0 | 4 / 1 | 1 / 1 |
| Blind 1 (10 bad, 35 clean) | 4 blind → 9 / 1 | 4 / 0 | 4 / 2 | 1 / 0 |
| Blind 2 (13 bad, 31 clean) | 5 blind → **13 / 0** | 6 / 0 | 6 / 1 | 1 / 0 |
| Damn Vulnerable MCP Server (35 bad, 53 clean) | 13 / 1 → 14 / 2 | 8 / 0 | 10 / 16 | 3 / 0 |
| Blind 3 (10 bad, 47 clean), code only | **4 / 0 blind** → 8 / 0 | 3 / 0 | 5 / 11 | 0 / 0 |
| Blind 4 (10 bad, 49 clean), code only | **5 / 1 blind** | 1 / 0 | 5 / 10 | 0 / 0 |

Earlier runs are kept: `results_before_risky.json` (first run), `results_blind3_blind.json` (blind set 3's blind
run), `results_before_attacks.json` and `results_after_attacks.json` (before and after the new attack inputs).
"Caught" for Verdict means proven, "be careful", or flagged for an AI test.

## What this shows

- **On bugs no tool had seen (blind sets 3 and 4), Verdict and Bandit catch about the same: 9 and 10 of 20.**
  Bandit pays for it with 21 false alarms; Verdict raised 1.
- **Verdict's proofs are never wrong:** 28 across six sets, each with the input that worked.
- **Fixes help on what they were built after, and a little on new bugs.** Verdict's blind score went from 4 of 10
  (set 3) to 5 of 10 (set 4), while its score on older sets rose to 9 of 10 and 13 of 13. That gap is the honest
  measure: about 50% of bugs it has never seen, not 90%.
- **Verdict's false alarms are never proofs**: 3 tool descriptions flagged for an AI test that wasn't run (no model,
  to keep it free), an `eval` with emptied built-ins that one benchmark calls safe, and a module import from a fixed
  list that the rule couldn't tell from one chosen by input.
- **What still gets past it:** missing authorisation checks, a server leaking its own secrets in an ordinary reply,
  command output that never comes back, archives that unpack outside their folder, and attacks on the AI that need
  a paid model to prove.

## Re-run it

```bash
docker build -t verdict-h2h:1 -f bench/h2h/Dockerfile bench/h2h
python bench/h2h/run_h2h.py          # writes bench/h2h/results.json
```
