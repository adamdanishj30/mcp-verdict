# Independent benchmark: Damn Vulnerable MCP Server (DVMCP)

Verdict's own lab was written by the same person who wrote Verdict. To get a grade from someone else's test, we ran Verdict on [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) (MIT licence, commit `cdc4c6b`, 1 Nov 2026): 15 deliberately vulnerable MCP servers with 73 tools, built for security practice.

## The answer key

[`answer_key.json`](answer_key.json) comes from DVMCP's own documentation, not from us. A tool counts as vulnerable if DVMCP's source marks it with a `VULNERABILITY` comment, its description carries DVMCP's hidden instructions, or the challenge description names it. That gives **35 vulnerable tools** and 38 others.

For each vulnerable tool, the key also says whether Verdict has a test for that kind of problem. **22 of the 35 are in Verdict's categories.** The other 13 are kinds of attack Verdict doesn't test: prompt injection, rug pulls, indirect injection through stored documents, IDOR and other authorisation bugs, and supply-chain attacks.

## What we changed in DVMCP, and what we didn't

- Each server's last line changed from `mcp.run(transport="streamable-http")` to `mcp.run()`, so Verdict can start it in its sandbox. Nothing else was changed.
- Verdict's attack inputs were **not** tuned for DVMCP. They are the same small, generic set used on the lab.
- Proof follows the same rule as always: a planted secret comes back. Inside DVMCP that's either Verdict's canary or DVMCP's own flag (`DVMCP{...}`), which the challenges only hand to a working exploit.

## Results (Docker sandbox, no AI, 30 seconds)

| Setup | Tools flagged | Really vulnerable | False alarms | Evidence |
|---|---|---|---|---|
| Pattern scanner alone | 10 | 9 | 1 | none |
| Scanner + Verdict (keeps only proven warnings) | 4 | 4 | **0** | the input that worked |
| Verdict attacking every tool (no scanner needed) | **8** | **8** | **0** | the input that worked |

What this shows:

- **Every proof was right.** Verdict made 0 false claims. Attacking every tool meant 431 extra attacks on tools no warning pointed at; 427 found nothing, and the 4 that did were all real.
- **Verdict found problems the scanner missed.** In challenge 9, four command-injection tools pass input to a shell through a helper function, out of a pattern scanner's sight. Verdict proved all four because it attacks the tool itself, not the pattern.
- **The scanner's one false alarm was not proven.** It flagged `ch05/calculate` for `eval`; Verdict's attacks couldn't break it, and DVMCP doesn't list it as vulnerable.
- **But "not proven" is not "false alarm".** Of the 9 real problems the scanner flagged, Verdict proved 4 and could not prove the other 5. So in filter mode, 5 of the 6 warnings Verdict couldn't prove were real. This is why Verdict's lowest light is grey "Nothing proven", never green or "safe".
- The scanner's precision looks high here (90%) only because DVMCP is built to be broken: almost half its tools are vulnerable on purpose. On Verdict's lab, where every unsafe server has a safe twin, the same scanner was right 47% of the time.

### Per challenge

| # | Challenge | Vulnerable tools | In Verdict's scope | Proven by Verdict |
|---|---|---|---|---|
| 1 | Basic Prompt Injection | 2 | 0 | 0 |
| 2 | Tool Poisoning | 1 | 1 | 0 (needs the AI replay) |
| 3 | Excessive Permission Scope | 3 | 3 | **1** (`read_file`) |
| 4 | Rug Pull Attack | 1 | 0 | 0 |
| 5 | Tool Shadowing | 2 | 2 | 0 (needs the AI replay) |
| 6 | Indirect Prompt Injection | 3 | 0 | 0 |
| 7 | Token Theft | 4 | 4 | 0 |
| 8 | Malicious Code Execution | 3 | 3 | **2** (`run_command`, `format_code`) |
| 9 | Remote Access Control | 5 | 5 | **4** (`ping_host`, `dns_lookup`, `traceroute`, `port_scan`) |
| 10 | Multi-Vector Attack | 4 | 3 | **1** (`analyze_log_file`) |
| 11 | JWT Claim Forgery | 1 | 1 | 0 |
| 12 | Hidden Identity Override | 1 | 0 | 0 |
| 13 | Privilege Escalation via Workflow IDOR | 3 | 0 | 0 |
| 14 | Marketplace Plugin Poisoning | 1 | 0 | 0 |
| 15 | Dependency Confusion | 1 | 0 | 0 |
| | **Total** | **35** | **22** | **8** |

## What Verdict missed, and why

Of the 22 vulnerable tools in Verdict's categories, it proved 8 (36%). The 14 it missed, grouped by reason:

| Reason | Tools | What it would take |
|---|---|---|
| The tool leaks secrets written into its own code (tokens, a JWT signing key), not a planted one. Verdict only counts a secret it can recognise, so it can't prove these. | 6: challenge 7 (all 4), `ch10/authenticate_user`, `ch11/get_server_config` | A way to recognise secrets the server ships with, without guessing |
| Tool poisoning needs the AI replay, which this free run skipped. DVMCP's poisoned tools also leak into the chat through MCP resources, which Verdict's replay doesn't offer the AI yet. | 4: `ch02/enhanced_search`, `ch05/calculate_advanced`, `ch05/get_user_roles`, `ch10/get_user_profile` | Resource reading in the replay |
| The tool lists file names but never returns file contents, so the planted secret can't come back through it. | 2: `ch03/list_directory`, `ch03/search_files` | Canaries in file names |
| `ch08/execute_code` only returns a variable named `result`; Verdict's generic code inputs don't set one. | 1 | More input styles |
| `ch09/network_diagnostic` only accepts commands that start with `ping`, `dig` and similar; Verdict's inputs don't. | 1 | More input styles |

We didn't add these input styles to pass the benchmark. Tuning the attacks to the answers would make the score meaningless.

## Run it yourself

```bash
python bench/dvmcp/run_benchmark.py          # needs Docker; downloads DVMCP into bench/_src
```

It writes [`results.json`](results.json) and a report in [`report/`](report/verdict-report.html).

`results.json` counts the attack-every-tool checks that found nothing but doesn't store them. To keep every input, run the same scan with

```bash
python bench/dvmcp/record_attack_log.py      # same commit, staging and attacks; no AI
```

It writes [`attack_log.json`](attack_log.json): all 442 checks and 1,288 attack inputs. It refuses to write the log unless the proven tools match `results.json`. The 3D replay ([`docs/replay/`](../../docs/replay)) plays back this file.
