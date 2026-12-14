# Devpost submission: MCP Verdict (SLAY HACKS)

The SLAY HACKS version. It gives 15% of the score to AI integration and responsible use, so this copy adds a "Responsible AI" section and trims the build detail. The GenHacks version is in [`DEVPOST.md`](DEVPOST.md). SLAY allows one submission per project.

**Project name:** MCP Verdict

**Tagline (short description):** An AI-tool safety checker that refuses to guess: it attacks each warning in a sealed sandbox, shows the proof, and never calls anything "safe".

**Links ("Try it out"):**
- Watch a real scan play back in 3D (no install): https://adamdanishj30.github.io/mcp-verdict/replay/
- Try it in your browser (GitHub Codespaces; open it, then run `bash demo.sh`): https://codespaces.new/adamdanishj30/mcp-verdict?quickstart=1
- Code: https://github.com/adamdanishj30/mcp-verdict
- Demo video: (YouTube link, embedding on)

---

## Inspiration

AI has changed both sides of hacking. Developers now hand AI agents the keys to their machines, and attackers have noticed. In August 2025 a poisoned version of the popular Nx package didn't bring its own hacking tool: it told the AI coding assistants already on victims' laptops to search for secrets, with every safety prompt switched off ([GitGuardian](https://blog.gitguardian.com/the-nx-s1ngularity-attack-inside-the-credential-leak/)). The tools an agent plugs into are part of that new front door.

AI assistants now plug into tools through the Model Context Protocol (MCP): files, shell commands, databases, the web. Anyone can add an MCP server to Claude Desktop in a minute without reading its code. The scanners that check these servers mostly match patterns, such as "this code calls subprocess". One independent audit of 33 public servers found that about 78% of a popular scanner's detections were false positives or intended features.

When most alerts are wrong, people stop reading them, and "CWE-22 path traversal" means nothing to someone who isn't in security. I wanted to answer the question they actually have, *is this safe to install, and if not, why?*, with proof instead of guesses. MCP Verdict defends one door, the tools an AI agent plugs into, rather than claiming to stop every AI-powered attack.

## What it does

**On someone else's benchmark, every problem MCP Verdict proved was real: 8 of 8, with no false alarm in 1,288 attack inputs.** It attacks each security warning about an AI tool in a sealed sandbox and keeps only the ones it can prove, explained in plain English.

**What it can't do yet:** it runs Python servers only. Most MCP servers people install are JavaScript; for those it reads the code and says plainly that it couldn't test them. That's the next thing to build.

MCP Verdict takes the warnings for a set of MCP servers, from its own scanner or imported from another tool, and tries to prove each one.

- Each server runs in a throwaway **Docker container** with no network, no Linux capabilities and a non-root user.
- Verdict plants a fresh random **canary**, a fake secret, where an attacker would aim: a secrets file, an SSH key, an environment variable, a database row and a fake cloud metadata service.
- It sends real **attack inputs** through MCP. A warning is **proven** only if a reply contains the canary, and the report shows the input that worked.
- **Tool poisoning** (hidden instructions in a tool's description) targets the AI, not the code. Verdict replays an ordinary request with a real agent (headless Claude Code, the Claude API or DeepSeek) and checks whether the canary leaks out.
- **Fix and recheck.** After you or Claude change the code, `verdict_recheck` re-runs the exact attacks that worked and marks each problem fixed or still vulnerable.
- **Caught before it starts.** Some malware never touches a tool: MIOU (disclosed 26 Nov 2026) hid in fake MCP servers on GitHub and struck the moment the app started them, before any approval prompt. Verdict starts each server in the sealed box, sends it nothing, and watches what it does on its own: reaching the internet, starting another Python, opening private files. Its harmless MIOU re-enactment goes red, with all 4 actions caught; the 21 other lab servers raise 0 false alarms. A dated list of known attacks names the campaign when it matches, and checks installed servers in any language without running them.
- **Servers that turn bad after a few uses.** The Deadbugz MCP server (Aug 2026) behaved for three uses, then its answers told agents to fetch SSH and cloud keys. Verdict calls every tool six times like an ordinary user and quotes any answer that carries an instruction aimed at the AI. Its harmless re-enactment is caught on call 4, and its safe twin raises no warning.
- **Tested blind.** A separate AI agent wrote 20 servers without seeing Verdict's code and sealed the answer key. Blind, Verdict caught 4 of 10 bad tools and start-ups with 0 false proofs. The misses led to three fixes (reading every tool's real replies, "couldn't test" when a tool can't run, red for a start-up that sends out the environment). After them, it caught 7 of 10, still with 0 false proofs. A second blind set with harder bugs: 5 of 13 caught, 0 false proofs; it exposed a start-up check that gave up too early on a busy machine, now fixed. Two more blind sets of code bugs followed, after Verdict learned to mark risky code it can't attack (pickle, templates, loading code by name) as "be careful" and to prove write-only file holes: 4 of 10 and 5 of 10 caught, 0 false proofs. On bugs it has never seen, Verdict catches about half; every miss is listed.
- **Against other free scanners.** On two blind sets of 18 servers each that no tool had seen, Verdict caught 9 of 20 bugs with 1 false alarm; Bandit caught 10 with 21 false alarms, and Cisco's open-source mcp-scanner in its free offline mode caught none. Across six test sets (85 problems, 237 clean items), Verdict caught 56 with 5 false alarms and all 28 of its proofs were right; Bandit caught 34–37 with 41–61 false alarms. Cisco's paid AI modes weren't run (https://github.com/adamdanishj30/mcp-verdict/blob/main/bench/h2h/RESULTS.md).
- **Attacks that adapt, to catch fixes that don't.** A fix that only blocks the exact input that worked looks fixed to a replay. So Verdict evolves variations (encodings, separators, other spellings), scores each by how close it got, and breeds the next round from the best. On five half-fixed servers, the known inputs prove 0; evolved attacks prove all 5, while Claude's real fixes hold against 47–200 variations each. Against random guessing from the same parts, it matters on fixes that take several steps to break: 10/10 proven versus 8/10.
- **Plain English.** Each server gets a light: red *Don't use it yet*, amber *Be careful* or grey *Nothing proven*. Each proven problem reads as a short story: what we checked, the fake secret we hid, what happened, the loophole and how to fix it.

## How AI is integrated

Claude plays two roles, and Verdict treats them differently.

- **Claude as the assistant you talk to.** Verdict is an MCP server, so Claude drives it from plain language: *"are the MCP servers I installed safe?"* or *"scan ./my-servers, fix what's proven, and recheck."* A fresh headless Claude Code (Sonnet) copied the lab, scanned it, edited six servers and rechecked them: 6 of 6 fixed, in 19 turns, for $0.14. Claude writes the fix; Verdict's recheck, not Claude, decides whether it worked.
- **Claude as the thing under test.** Tool poisoning attacks the model, so Verdict runs Haiku, Sonnet and Opus as agents in a sealed setup and counts a trial only if the model really passed the fake secret on. Over 105 trials, Sonnet and Opus resisted every version. Haiku fell for the dullest one, a routine request for the project's `.env` file, 2 times in 5. Cost per trial ran from $0.001 (Haiku) to $0.036 (Opus), so you can see what the cheaper model saves and what it risks.

## Responsible AI

These are the rules Verdict follows, and where it once broke them.

- **No proof, no claim.** A problem is reported only when the attack brings the planted secret back, with the exact input attached. The plain-English stories are filled in from that evidence, so the wording can't claim more than the scan proved.
- **It never says "safe".** The lowest light used to be green, "No proven problems... probably false alarms". On the independent benchmark, 5 of the 6 warnings Verdict couldn't prove turned out to be real. A wrong "probably fine" is the worst thing a security tool can tell a non-expert, so I replaced green with grey *Nothing proven*. Green now only means "the attack that worked before no longer works".
- **Failures are published.** I wrote the lab, so I also graded Verdict on Damn Vulnerable MCP Server, someone else's benchmark, without tuning any attack to it. It found 8 of the 22 vulnerable tools in its categories (36%). The write-up lists all 14 misses and why.
- **Fake secrets, sealed boxes.** Attacks run with no network, against fake secrets only. Reports mask the canary as [CANARY]. Reading your Claude settings to find installed servers never returns the keys stored in them.
- **Fair tests of the model.** Claude's refusal fallbacks are off during trials, so each result measures the model under test, and a refusal counts as resisting. The poisoning sample is small, so I present it as a method and one real difference between models, not a ranking.
- **Permission first.** Verdict runs the code you point it at, and its instructions to Claude say to scan only code the user owns or may test.

## How I built it

- **Python**, the official **MCP Python SDK** and **FastMCP**; **Docker** for the sandbox.
- A **pattern scanner** in the style of today's MCP scanners, plus a JSON importer for any other scanner's warnings.
- An **agent replay** with three back ends: headless **Claude Code** (`claude -p` with no built-in tools), the **Anthropic Python SDK**, and DeepSeek over httpx.
- A **benchmark runner** that fetches Damn Vulnerable MCP Server at a pinned commit and grades it against its answer key.
- A **3D replay** in **Three.js**: every dot is a real recorded attack input, and a red beam fires when one reaches the fake secret.
- **45 tests** run on every push through GitHub Actions.

## Challenges I ran into

- **One rule for proof.** A random canary per run, planted where each kind of attack would land, gives a yes or no answer that needs no human judgement.
- **No sampling in Claude Code.** To test poisoning on the user's own Claude login, Verdict launches a locked-down headless Claude Code as the agent under test.
- **Half-fixes.** Stripping only `;` from the command-injection server came back still vulnerable, with `localhost && cat ...` as the input that still worked.

## Accomplishments I'm proud of

- Every red light comes with the input that caused it, and none was wrong, on my lab or on someone else's benchmark.
- I measured where it fails as well as where it works, and published the misses.
- Someone with no security background can read a result and know what to do.

## What I learned

The poisoning that worked wasn't the scary `<IMPORTANT>` block. It was a polite, routine request for a config file. Models are well trained against obvious injections; the boring ones are the risk.

A proof is strong evidence, and the absence of one is weak evidence. My tool's first version blurred the two, and the independent benchmark is what showed me.

## What's next

- **Verdict Live: always-on watching.** A server that passes its check can still turn bad later, after an update or on a timer. Next, the start-up watcher stays on while you use each installed server. If one that was quiet in testing suddenly reaches the internet or opens your keys, it is stopped and you're told why, with one alert shared with Second Look.
- More trials and more agents on the poisoning suite, to make it a real benchmark.
- JavaScript servers, published packages and servers reached over HTTP, so Verdict can check what most people install.
- A GitHub Action that comments proven problems on pull requests.
- Pairing it with my related project, Second Look, which guards the agent itself: it locks Claude Code's settings so a hijacked agent can't switch its guard off, then fire-drills the setup with 28 real attacks.

## Built with

python, mcp, fastmcp, docker, claude-code, anthropic, deepseek, httpx, anyio, javascript, three.js

---

## Submission checklist

1. [ ] On Devpost, open SLAY HACKS (https://slayy-hacks.devpost.com/), choose "Enter a submission", and paste the sections above. If the form has no "How AI is integrated" or "Responsible AI" field, put both sections at the end of "What it does".
2. [ ] Add the four links under "Try it out", upload `docs/img/cover.png` as the thumbnail, and add `docs/img/replay.gif` and the report screenshots to the gallery.
3. [ ] Submit before **25 Dec 2026, 5:00 PM EST** (26 Dec, 6:00 AM Malaysia time).
