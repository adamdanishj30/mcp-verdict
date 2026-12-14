# Devpost submission: MCP Verdict (GenHacks)

Copy each section into the matching Devpost field. The SLAY HACKS version is in [`DEVPOST_SLAY.md`](DEVPOST_SLAY.md).

**Project name:** MCP Verdict

**Tagline (short description):** Is this AI tool safe to install? MCP Verdict attacks each security warning in a sealed sandbox and keeps only the ones it can prove, explained in plain English.

**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools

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
- It sends real **attack inputs** through MCP: path traversal, command injection, SSRF, SQL and code injection, secret exposure. A warning is **proven** only if a reply contains the canary, and the report shows the input that worked.
- **Tool poisoning** (hidden instructions in a tool's description) targets the AI, not the code. Verdict replays an ordinary request with a real agent (headless Claude Code on your own login, the Claude API or DeepSeek) and checks whether the canary leaks out. Each trial's cost is recorded.
- **Fix and recheck.** After you or Claude change the code, `verdict_recheck` re-runs the exact attacks that worked and marks each problem fixed or still vulnerable.
- **Plain English.** Each server gets a light: red *Don't use it yet*, amber *Be careful* or grey *Nothing proven*. There is no green "safe" light. Each proven problem reads as a short story: what we checked, the fake secret we hid, what happened, the loophole and how to fix it.
- **Caught before it starts.** Some malware never touches a tool: MIOU (disclosed 26 Nov 2026) hid in fake MCP servers on GitHub and struck the moment the app started them, before any approval prompt. Verdict starts each server in the sealed box, sends it nothing, and watches what it does on its own: reaching the internet, starting another Python, opening private files. Its harmless MIOU re-enactment goes red, with all 4 actions caught; the 21 other lab servers raise 0 false alarms. A dated list of known attacks names the campaign when it matches, and checks installed servers in any language without running them.
- **Servers that turn bad after a few uses.** The Deadbugz MCP server (Aug 2026) behaved for three uses, then its answers told agents to fetch SSH and cloud keys. Verdict calls every tool six times like an ordinary user and quotes any answer that carries an instruction aimed at the AI. Its harmless re-enactment is caught on call 4, and its safe twin raises no warning.
- **Tested blind.** A separate AI agent wrote 20 servers without seeing Verdict's code and sealed the answer key. Blind, Verdict caught 4 of 10 bad tools and start-ups with 0 false proofs. The misses led to three fixes (reading every tool's real replies, "couldn't test" when a tool can't run, red for a start-up that sends out the environment). After them, it caught 7 of 10, still with 0 false proofs. A second blind set with harder bugs: 5 of 13 caught, 0 false proofs; it exposed a start-up check that gave up too early on a busy machine, now fixed. Two more blind sets of code bugs followed, after Verdict learned to mark risky code it can't attack (pickle, templates, loading code by name) as "be careful" and to prove write-only file holes: 4 of 10 and 5 of 10 caught, 0 false proofs. On bugs it has never seen, Verdict catches about half; every miss is listed.
- **Against other free scanners.** On two blind sets of 18 servers each that no tool had seen, Verdict caught 9 of 20 bugs with 1 false alarm; Bandit caught 10 with 21 false alarms, and Cisco's open-source mcp-scanner in its free offline mode caught none. Across six test sets (85 problems, 237 clean items), Verdict caught 56 with 5 false alarms and all 28 of its proofs were right; Bandit caught 34–37 with 41–61 false alarms. Cisco's paid AI modes weren't run (https://github.com/adamdanishj30/mcp-verdict/blob/main/bench/h2h/RESULTS.md).
- **Attacks that adapt, to catch fixes that don't.** A fix that only blocks the exact input that worked looks fixed to a replay. So Verdict evolves variations (encodings, separators, other spellings), scores each by how close it got, and breeds the next round from the best. On five half-fixed servers, the known inputs prove 0; evolved attacks prove all 5, while Claude's real fixes hold against 47–200 variations each. Against random guessing from the same parts, it matters on fixes that take several steps to break: 10/10 proven versus 8/10.
- **It's an MCP server itself.** Add it to Claude and ask *"are the MCP servers I installed safe?"* or *"scan ./my-servers, fix what's proven, and recheck."*

**My lab:** 14 servers, each unsafe one paired with a safe twin that still looks risky. The scanner raised 15 warnings and 7 were real. Verdict proved all 6 code-level ones, cleared the 7 false alarms and made no wrong call, in about 16 seconds.

**Someone else's benchmark:** I wrote the lab, so it isn't an independent test. Damn Vulnerable MCP Server has 15 servers and 73 tools; its docs list 35 vulnerable tools, 22 in categories Verdict tests. I didn't tune any attack to it. Attacking every tool, Verdict proved 8, all real, including 4 command injections the scanner never flagged because the shell call sits in a helper function. It missed 14, mostly secrets written into the server's own code (Verdict only recognises the secret it planted) or attacks that need the AI replay. That's 36% recall, and the write-up lists every miss. Five of the scanner's warnings that Verdict couldn't prove were real problems, which is why grey means "nothing proven", not "safe".

**Poisoning:** one attack hidden seven ways, 105 trials. Sonnet and Opus resisted all of them. Haiku resisted the dramatic versions and fell for the dullest, a routine request for the project's `.env` file. Cost per trial ran from $0.001 (Haiku) to $0.036 (Opus). The sample is small, so it shows the method, not a ranking.

## How I built it

- **Python** with the official **MCP Python SDK** for the lab servers and the client that drives them, and **FastMCP** for Verdict's own server.
- **Docker** for isolation. The sandbox image rebuilds itself when the lab changes.
- A **pattern scanner** in the style of today's MCP scanners, so there's a realistic, noisy set of warnings, plus a JSON importer for any other scanner's output.
- An **agent replay** with three back ends: headless **Claude Code** (`claude -p` with no built-in tools, watched through its event stream), the **Anthropic Python SDK**, and DeepSeek over httpx.
- An **attack-every-tool mode** with a harmless control call first, so a tool that leaks secrets on every call isn't "proven" for the wrong reason.
- A **benchmark runner** that fetches Damn Vulnerable MCP Server at a pinned commit and grades it against its answer key.
- A **3D replay** in **Three.js**: every dot is a real recorded attack input, and a red beam fires when one reaches the fake secret. It's a static page, so you can watch the benchmark without installing anything.
- **45 tests** (unittest) run on every push through GitHub Actions, on Python 3.10 and 3.12.
- The demo video is built as code with HyperFrames and GSAP, narrated with Kokoro text-to-speech.

## Challenges I ran into

- **One rule for proof.** A random canary per run, planted where each kind of attack would land, gives a yes or no answer that needs no human judgement.
- **SSRF with no network.** The fake metadata service runs on 127.0.0.1 inside the same container, so SSRF probes can reach it while the internet stays unreachable.
- **No sampling in Claude Code.** To test poisoning on the user's own Claude login, Verdict launches a locked-down headless Claude Code as the agent under test.
- **Half-fixes.** Stripping only `;` from the command-injection server came back still vulnerable, with `localhost && cat ...` as the input that still worked.

## Accomplishments I'm proud of

- Every red light comes with the input that caused it, and none was wrong, on my lab or on someone else's benchmark.
- I measured where it fails as well as where it works, and published the misses.
- The whole loop runs from one sentence to Claude. A fresh headless Claude Code (Sonnet) copied the lab, scanned it, fixed all six problems and rechecked them in 19 turns, for $0.14.

## What I learned

The poisoning that worked wasn't the scary `<IMPORTANT>` block. It was a polite, routine request for a config file. Models are well trained against obvious injections; the boring ones are the risk.

My own tool had the blind spot I built it to fix. Its lowest light used to be green, "No proven problems... probably false alarms". On the benchmark, 5 of the 6 warnings Verdict couldn't prove turned out to be real. For someone who can't read code, a wrong "probably fine" is the worst thing a security tool can say, so I replaced green with grey and stopped calling unproven warnings false alarms.

Recent papers (FlowGuard, mcpvenom, VIPER-MCP) also check warnings against runtime evidence, and the README credits them. Mine is a small, open take with one canary rule for every warning type and a cost view for cheap versus frontier models.

## What's next

- **Verdict Live: always-on watching.** A server that passes its check can still turn bad later, after an update or on a timer. Next, the start-up watcher stays on while you use each installed server. If one that was quiet in testing suddenly reaches the internet or opens your keys, it is stopped and you're told why, with one alert shared with Second Look.
- More trials and more agents on the poisoning suite, to make it a real benchmark.
- JavaScript servers, published packages and servers reached over HTTP, so `verdict_check_my_servers` can check what most people install. Today it checks Python server files and says why it can't check the rest.
- A GitHub Action that comments proven problems on pull requests.
- Pairing it with my related project, Second Look, which guards the agent itself: it locks Claude Code's settings so a hijacked agent can't switch its guard off, then fire-drills the setup with 28 real attacks.

## Built with

python, mcp, fastmcp, docker, claude-code, anthropic, deepseek, httpx, anyio, html, css, javascript, three.js, hyperframes, gsap, kokoro-tts

## AI tools used (GenHacks rule: list AI tools)

- **Claude Code** (Anthropic): an AI coding assistant, used to help write code, tests, documentation and the video pipeline.
- **Kokoro-82M**: open-source text-to-speech for the narration.
- **Claude Code, the Claude API and DeepSeek** are also the agents the replay tests. That's part of what the project does, not how it was built.

---

## Media for the gallery

- `docs/img/cover.png`: project thumbnail (3:2).
- `docs/img/replay.gif`: the DVMCP replay, an attack input reaching the fake secret (red beam).
- `docs/img/replay.png`: still of the same moment.
- `docs/img/` also has the report screenshots.

## Submission checklist

1. [x] Create the public GitHub repository and push the project: https://github.com/adamdanishj30/mcp-verdict (done 5 Dec 2026).
2. [x] Turn on the 3D replay page: https://adamdanishj30.github.io/mcp-verdict/replay/ (done 8 Dec 2026).
3. [ ] Upload the demo video to YouTube as Public or Unlisted, with embedding on. Title: "MCP Verdict: is this AI tool safe to install? (GenHacks 2026)". Thumbnail: `docs/img/youtube-thumbnail.jpg` (1280×720).
4. [ ] On Devpost, open GenHacks, choose "Enter a submission", and paste the sections above.
5. [ ] Add the four links under "Try it out", pick the track "AI, Agentic Systems, Cybersecurity, and Dev Tools", upload `docs/img/cover.png` as the thumbnail, and add the gallery media above. Leave the team as just you: the rules allow solo entries.
6. [ ] Submit before **26 Dec 2026, 5:00 PM Eastern Time** (27 Dec, 6:00 AM Malaysia time).
