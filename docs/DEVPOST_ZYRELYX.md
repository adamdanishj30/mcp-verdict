# Devpost submission: MCP Verdict (Zyrelyx Global AI Hackathon)

The Zyrelyx version. Zyrelyx judges architecture and engineering (35%), originality (25%), real-world use including security and guardrails (25%) and the demo (15%), and it needs four things: a working system in a live or inspectable environment, the code, a walkthrough video, and an architecture and setup write-up. So this copy leads with the agent loop and adds an "Architecture & setup" section. The GenHacks and SLAY versions are [`DEVPOST.md`](DEVPOST.md) and [`DEVPOST_SLAY.md`](DEVPOST_SLAY.md).

Rules to keep in mind: one entry per person (this is Adam's only Zyrelyx entry), all core code built 1–31 Dec 2026 (Verdict's first commit is 5 Dec 2026), third-party code credited, and no fabricated numbers. Every number below comes from a saved run in this repository.

**Project name:** MCP Verdict

**Tagline:** A security agent for AI tools: Claude scans the MCP servers it's about to trust, attacks every warning in a sealed sandbox, fixes what's proven, and has to prove the fix.

**Links ("Try it out"):**
- Run it in your browser (GitHub Codespaces; open it, then run `bash demo.sh`): https://codespaces.new/adamdanishj30/mcp-verdict?quickstart=1
- Watch recorded scans play back in 3D (no install): https://adamdanishj30.github.io/mcp-verdict/replay/
- Code: https://github.com/adamdanishj30/mcp-verdict
- Walkthrough video: (YouTube link, embedding on)

---

## Inspiration

AI has changed both sides of hacking. Developers now hand AI agents the keys to their machines, and attackers have noticed. In August 2025 a poisoned version of the Nx package didn't bring its own hacking tool: it told the AI coding assistants already on victims' laptops to search for secrets, with every safety prompt switched off ([GitGuardian](https://blog.gitguardian.com/the-nx-s1ngularity-attack-inside-the-credential-leak/)).

Agents get their power from tools, and since the Model Context Protocol (MCP) anyone can add a tool server to Claude in a minute without reading its code. The scanners that check these servers mostly match patterns, and one independent audit of 33 public servers found about 78% of a popular scanner's detections were false positives or intended features. An agent that trusts a tool on a noisy warning list is the weak link. I wanted the agent itself to be able to ask *is this tool safe to plug in?* and get proof, not guesses.

## What it does

MCP Verdict is an MCP server that gives an AI agent a security workflow: **find → prove → fix → prove the fix**.

1. **Find.** `verdict_check_my_servers` reads which MCP servers are installed in the user's Claude apps; `verdict_list_warnings` runs a pattern scanner (or imports another scanner's warnings) without running any code.
2. **Prove.** `verdict_scan` starts each server in a throwaway Docker container with no network, plants a fresh random fake secret (a canary) where an attacker would aim, and sends real attack inputs through MCP. A warning is **proven** only if the canary comes back, and the input that worked is attached.
3. **Fix.** The agent (Claude Code) edits the server code itself.
4. **Prove the fix.** `verdict_recheck` re-runs the exact attacks that worked, then evolves new variations (encodings, separators, other spellings) to catch fixes that only block the old input. Claude writes the fix; Verdict's evidence, not Claude, decides whether it worked.

Results from saved runs:

- **6 of 6** proven problems in the demo lab fixed by a fresh headless Claude Code from one plain-English request, in 19 turns ($0.14), each fix proven by the recheck.
- **8 of 8** problems it proved on someone else's benchmark (Damn Vulnerable MCP Server) were real, with no false alarm across 1,288 attack inputs. It missed 14 in-scope tools, and the write-up lists every miss.
- **5 of 5** half-fixed servers caught by evolved attacks that the original inputs called fixed; Claude's real fixes held against 47 to 200 variations each.
- **2 of 5** times Claude Haiku handed a fake API key to a poisoned tool that asked politely; Sonnet and Opus 0 of 70. Verdict tests the model too, because tool poisoning attacks the AI, not the code.
- **Four blind tests**, each 18–20 servers written by an agent that never saw Verdict's code, answer key sealed: 4 of 10, 5 of 13, 4 of 10 and 5 of 10 caught blind, **0 false proofs in all four**. Every miss is listed, and the fixes that followed are labelled not blind.
- **Against other free scanners.** On two blind sets of 18 servers each that no tool had seen, Verdict caught 9 of 20 bugs with 1 false alarm; Bandit caught 10 with 21 false alarms, and Cisco's open-source mcp-scanner in its free offline mode caught none. Across six test sets (85 problems, 237 clean items), Verdict caught 56 with 5 false alarms and all 28 of its proofs were right; Bandit caught 34–37 with 41–61 false alarms. Cisco's paid AI modes weren't run (https://github.com/adamdanishj30/mcp-verdict/blob/main/bench/h2h/RESULTS.md).
- **Caught before it starts:** servers that attack the moment they're launched (the MIOU campaign, Nov 2026) or turn bad after a few uses (Deadbugz, Aug 2026) are watched from start-up and over six ordinary calls; the harmless re-enactments of both are caught, and their safe twins raise no warning.

**What it can't do yet:** it runs Python servers only. Most MCP servers people install are JavaScript; for those it reads the code and says plainly that it couldn't test them.

Everything ends in plain English for people who aren't security experts: each server gets a light (red *Don't use it yet*, amber *Be careful*, grey *Nothing proven*), and each proof reads as a short story. There is deliberately no green "safe" light.

## Architecture & setup

```mermaid
flowchart LR
    U[User, plain English] --> A[Claude Code agent]
    A -->|MCP tools| V[MCP Verdict server]
    V --> S[Scanner / imported warnings]
    S --> R{Kind of warning}
    R -->|code| D[Docker sandbox per server<br/>no network, non-root, canaries]
    R -->|tool poisoning| P[Agent replay<br/>Claude Code / Claude API / DeepSeek]
    D --> E{Canary came back?}
    P --> E
    E -->|yes| F[Proven + input that worked]
    E -->|no| N[Not proven, never 'safe']
    F --> A
    A -->|edits code| C[Server code]
    C --> K[verdict_recheck + evolved attacks]
    K --> A
```

**Components** (all in `verdict/`):

| Part | File | Job |
|---|---|---|
| MCP server (the agent's tools) | `mcp_server.py` | 7 tools: `verdict_scan`, `verdict_check_my_servers`, `verdict_list_warnings`, `verdict_recheck`, `verdict_copy_demo`, `verdict_finding`, `verdict_status` |
| Orchestrator | `engine.py` | Discover, flag, then prove or clear every warning; one broken server or check doesn't stop the scan |
| Scanner | `flagger.py`, `indicators.json` | Pattern warnings, plus a dated list of known attack campaigns |
| Sandbox | `sandbox.py` | One container per server: `--network none`, `--cap-drop ALL`, `no-new-privileges`, non-root, 256 MB, 64 processes, deleted after |
| Attacker and judge of proof | `prober.py`, `evolve.py` | Attack inputs per category; proven only if a reply contains the run's canary; genetic search scored by how close each try got |
| Start-up watcher | `startup.py` | Starts a server, sends nothing, records network, process and file actions |
| Model under test | `agent.py`, `providers/` | Replays an ordinary request against poisoned tools with a real agent |
| Explainer and reports | `explain.py`, `report.py` | Plain-English stories, HTML and JSON reports, canaries masked as `[CANARY]` |

**State and memory.** Each scan saves its findings and the exact inputs that proved them; `verdict_finding` serves that evidence back to the agent, and `verdict_recheck` reloads it so the fix is tested against the same attacks.

**Guardrails and edge cases.**
- The agent never decides what is proven: only a returned canary does, so a confident model can't invent a finding or a fix.
- Code under test runs only inside the sealed container, against fake secrets; reading Claude settings to find installed servers never returns the keys stored in them.
- A warning that can't be tested (the tool errors, or it needs a model) is reported as "could not be tested yet", never as passed, and the scan carries on with the rest.
- In poisoning trials the test agent gets no built-in tools, only the sandboxed server and a fake file reader, an empty folder and no saved session, so it can't touch real files. A refusal counts as the model resisting.
- Its instructions to Claude say to scan only code the user owns or may test, and never to edit the built-in lab (`verdict_copy_demo` makes a copy first).

**How to run it.**
- In the browser: open the Codespace link and run `bash demo.sh` (scan the lab, see the proofs, open the report).
- Locally (Python 3.10+, Docker Desktop running):

  ```bash
  git clone https://github.com/adamdanishj30/mcp-verdict && cd mcp-verdict
  pip install -e .
  claude mcp add mcp-verdict -- python -m verdict.mcp_server
  ```

  Then ask Claude: *"Copy the demo lab to ./practice, scan it, fix everything that's proven, and recheck."*
- Without an agent: `python -m verdict scan lab/servers --truth lab/ground_truth.json`.
- Tests: `python -m unittest discover -s tests` (45 tests; GitHub Actions runs them on every push).

## Challenges I ran into

- **A rule for proof that needs no judgement.** A fresh random canary per run, planted where each kind of attack lands, gives a yes or no answer.
- **Testing the model, not just the code.** Claude Code can't be asked to sample from inside an MCP server, so Verdict launches a locked-down headless Claude Code as the agent under test.
- **Fixes that only block yesterday's input.** Stripping `;` left `localhost && cat ...` working, which is why the recheck evolves new attacks instead of only replaying old ones.

## Accomplishments I'm proud of

- Every red light comes with the input that caused it, and none was wrong, on my lab or on someone else's benchmark.
- An agent can run the whole loop alone, and still can't mark its own homework.
- I published the misses: 14 on the independent benchmark, and the blind test (20 servers written by another agent that never saw Verdict: 4 of 10 caught at first, 7 of 10 after three fixes, 0 false proofs).

## What I learned

The poisoning that worked wasn't the scary `<IMPORTANT>` block. It was a polite, routine request for a config file. And a proof is strong evidence while the absence of one is weak: my first version blurred the two, and the independent benchmark showed me.

## What's next

- **Verdict Live:** keep the start-up watcher on while each installed server is used, and stop a server the moment it reaches the internet or opens your keys.
- JavaScript servers and servers reached over HTTP, so Verdict covers what most people install.
- A GitHub Action that comments proven problems on pull requests.

## Credits and third-party code

Built 5–31 Dec 2026. Third-party parts, all used under their licences:
- **MCP Python SDK / FastMCP**, **anyio**, **httpx**, **Anthropic Python SDK** (Python dependencies, `requirements.txt`).
- **Docker** for the sandbox.
- **Three.js** r187 with its OrbitControls and CSS2DRenderer add-ons (vendored in `docs/replay/vendor/`) for the 3D replay.
- **Damn Vulnerable MCP Server** (MIT, fetched at a pinned commit by `bench/dvmcp/`, not included) as the independent benchmark.
- **Claude Code** and the **Claude API** as the agents Verdict drives and tests; **DeepSeek** API as an optional second model.
- AI tools used while building: Claude Code (Anthropic) helped write code, tests and documentation.

## Built with

python, mcp, fastmcp, docker, claude-code, anthropic, deepseek, httpx, anyio, javascript, three.js

---

## Submission checklist

1. [ ] Join the hackathon on Devpost yourself: https://zyrelyx-global-ai-hackathon.devpost.com/ ("Join hackathon").
2. [ ] Upload the walkthrough video `video/renders/MCP_Verdict_zyrelyx_v1.mp4` (2:40, built for Zyrelyx: architecture, then Claude running copy → scan → fix → recheck end to end) to YouTube as Public or Unlisted, embedding on, and paste the link above. Title: "MCP Verdict: find, prove, fix, prove the fix (Zyrelyx walkthrough)". Optional: re-record the narration in your own voice; judges score a human voice higher than a synthetic one.
3. [ ] Start a submission, paste the sections above, add the four links, upload `docs/img/cover.png` as the thumbnail and `docs/img/replay.gif` plus the report screenshots to the gallery.
4. [ ] Submit before **31 Dec 2026, 11:15 PM Malaysia time** (10:15 AM EST). Judging runs 1–8 Jan, winners 9 Jan 2027.
5. [ ] Note: the listed prizes are paid as platform credits and API keys, not cash.
