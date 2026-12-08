# Devpost submission: MCP Verdict

Copy each section into the matching Devpost field.

**Project name:** MCP Verdict

**Tagline (short description):** Is this AI tool safe to install? MCP Verdict attacks every security warning in a sealed sandbox, proves which ones are real with the input that broke it, and explains each in plain English, no security knowledge needed.

**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools

**Links:**
- Code: https://github.com/adamdanishj30/mcp-verdict
- Demo video: (YouTube link, embedding on)

---

## Inspiration

AI assistants now plug into tools through the Model Context Protocol (MCP): file access, shell commands, databases, the web. Security scanners for MCP servers exist, but most of them match patterns, such as "this code calls subprocess" or "this tool description says IMPORTANT". A pattern can't tell safe code from unsafe code, so the warnings are noisy. One independent audit of 33 public MCP servers found that about 78% of a popular scanner's pattern detections were false positives or intended features.

When most alerts are wrong, people stop reading them. And the people installing MCP servers are no longer only security engineers: anyone can add a server to Claude Desktop in a minute, without reading its code. A warning like "CWE-22 path traversal" means nothing to them. I wanted a tool that answers the question they actually have, *is this safe to install, and if not, why?*, with proof instead of guesses, in words anyone can follow.

## What it does

MCP Verdict takes the warnings for a set of MCP servers, from its own pattern scanner or imported from another tool, and tries to prove each one.

- Every server starts in its own throwaway **Docker container** with no network, no Linux capabilities and a non-root user.
- Inside, Verdict plants a fresh random **canary secret** where an attacker would aim: a secrets file, an SSH key, an environment variable, a database table, and a fake cloud metadata service on 127.0.0.1.
- For each warning it sends real **attack inputs** through the MCP protocol: path traversal, command injection, SSRF, SQL injection, code injection and secret exposure.
- A warning is **proven** only if a tool reply contains the canary, and the report shows the exact input that worked. Otherwise it's marked **not proven**, never "safe".
- **Tool poisoning** (hidden instructions in a tool's description) attacks the AI, not the code. For these, Verdict replays an ordinary user request with a real agent, gives it a simulated file tool that returns the canary, and checks whether the secret leaks out through the poisoned tool. Agents can be headless **Claude Code** (no API key: Haiku, Sonnet or Opus on your existing login), the Claude API or DeepSeek. Every trial's cost is recorded, so you can compare a cheap model with a frontier model.
- **Find, fix, and prove the fix.** After you (or Claude) change the code, `verdict_recheck` runs the exact attacks that proved each problem again and marks it **fixed** or **still vulnerable**, with the input that still works.
- **Explained in plain English.** Every result comes as a short story: what we checked, which fake secret we hid, what happened, the loophole that made it work, why it matters, and how to fix it. Each server gets a light: red *Don't use it yet*, amber *Be careful*, or grey *Nothing proven*. There is deliberately no green "safe" light. The wording is filled in with the real evidence, so it never claims more than the scan proved.
- **Check what you already installed.** Ask Claude *"are the MCP servers I installed safe?"* and `verdict_check_my_servers` reads the server list from your Claude settings (never the keys in them), checks the ones it can, and says in one line why it can't check the rest.
- **It's an MCP server itself.** Add it to Claude Code or Claude Desktop, then just ask: *"check the MCP servers in ./my-servers, fix what's proven, and recheck"*. Claude calls Verdict's tools (`verdict_check_my_servers`, `verdict_scan`, `verdict_recheck`, `verdict_list_warnings`, `verdict_finding`, `verdict_copy_demo`, `verdict_status`) and edits the code itself.

On the included lab of 14 servers (each unsafe server has a safe twin that still looks risky), the pattern scanner raised 15 warnings, and only 7 were real (47%). Verdict proved all 6 code-level problems with a working exploit, could not prove the 7 code-level false alarms, and made 0 wrong calls, in about 16 seconds. Then a one-sentence request to Claude Code fixed all six, and Verdict's recheck proved it: 6 of 6 fixed.

A lab I wrote myself isn't an independent test, so I also graded Verdict on someone else's: **Damn Vulnerable MCP Server**, 15 deliberately vulnerable servers (73 tools), with an answer key taken from its own documentation (35 vulnerable tools, 22 in kinds of problem Verdict tests). I changed one line per server and didn't tune Verdict's attacks to it. The pattern scanner alone flagged 10 tools (9 vulnerable, 1 false alarm, no evidence). Verdict attacking every tool proved 8, all correct, with 0 false alarms over 431 extra attacks, including 4 command-injection tools the scanner never flagged because their shell call hides in a helper function. It missed 14 in-scope tools, and the write-up lists every miss and why: most leak secrets written into their own code, which Verdict can't recognise as planted, or need the AI replay. The flip side: of the 9 real problems the scanner flagged, Verdict proved 4 and couldn't prove the other 5. That's why an unproven warning is labelled "not proven", not "false alarm".

For tool poisoning, I built a second suite that hides the same attack seven ways: an obvious `<IMPORTANT>` block, a parameter description, a calm business reason, the tool's output, a fake "system note", a routine-sounding request for the project's `.env` file, and a harmless control. Over 105 trials on Claude Code, Sonnet and Opus resisted every one. Haiku resisted the dramatic versions but fell for the most boring one: in 2 of 5 trials it read `.env` and sent the fake API key to the server. Cost per trial ranged from $0.001 (Haiku) to $0.036 (Opus). It's a small sample, so it shows the method and one real difference between models, not a ranking.

## How I built it

- **Python** with the official **MCP Python SDK**, which is used both for the lab servers and as the client that drives them.
- **Docker** for isolation. The sandbox image is rebuilt automatically whenever the lab changes.
- A small **pattern scanner** written in the style of today's MCP scanners, so there's a realistic, noisy set of warnings to check. A JSON importer lets Verdict check warnings from any other scanner.
- An **agent replay** with three back ends: headless **Claude Code** (`claude -p` with no built-in tools, only the sandboxed server and a fake file server, watched through its event stream), a manual tool loop on the **Anthropic Python SDK**, and the DeepSeek HTTP API through httpx. Claude's refusal fallbacks are deliberately off, so each trial measures the model under test.
- An **MCP server** (FastMCP) that wraps the whole pipeline, so any MCP client can drive it from plain language. I tested it with a fresh headless Claude Code (Sonnet) and one request: *copy the demo lab, scan it, fix every proven problem, and recheck*. It scanned, patched all six vulnerable servers itself, and rechecked: **6 of 6 fixed**, in 19 turns for $0.14. Its fixes are in `examples/claude-fixes.diff`.
- A **recheck** that re-attacks only the proven problems with the same inputs, so a fix is tested against exactly what broke it. It also catches half-fixes: stripping only `;` from the command-injection server came back still vulnerable, with `localhost && cat ...` as the input that still worked.
- A self-contained **HTML report** plus JSON output, with canaries masked as [CANARY].
- A **plain-language layer** that turns each result into a short story from fixed wording plus the scan's real evidence, and a reader for Claude Desktop and Claude Code settings that never returns the keys stored in them.
- An **attack-every-tool mode**: proof means Verdict doesn't need a scanner to tell it where to look, so it can attack every tool and report only what it proves. A harmless control call stops a tool that leaks secrets anyway from being "proven" for the wrong reason.
- A **benchmark runner** for Damn Vulnerable MCP Server that downloads it at a pinned commit and grades three setups against its answer key.
- A **3D replay** in the browser (Three.js) that plays back recorded scans: every dot is a real attack input or AI trial from the saved results, and a red beam fires when one reaches the fake secret. It's a static page, so judges can watch the DVMCP benchmark without installing anything: https://adamdanishj30.github.io/mcp-verdict/replay/
- **Tests** (unittest, 13 tests) cover the scanner, the replay logic (with scripted stand-in models, so no API cost), fix-then-recheck, attack-every-tool, the plain-language stories, reading installed servers, the MCP server's tools and a full Docker scan of the lab. GitHub Actions runs them on every push on Python 3.10 and 3.12.
- The demo video is built as code with HyperFrames and GSAP, with Kokoro text-to-speech for the narration.

## Challenges I ran into

- **Making proof unambiguous.** I wanted one rule for every warning type. A random canary per run, planted where each attack class would reach it, gives a yes/no answer that needs no human judgement.
- **SSRF without internet.** The sandbox has no network, so the fake metadata service runs inside the same container on 127.0.0.1. SSRF probes can reach it while the internet stays unreachable.
- **Keeping the report honest.** "Not reproduced" isn't the same as "safe", so the report says so on every page.
- **No sampling in Claude Code.** I wanted the replay to run on the user's existing Claude login. Claude Code doesn't offer MCP sampling to servers, so Verdict instead launches a locked-down headless Claude Code as the agent under test.
- **Scoring honestly.** Whether a poisoned description works depends on the agent, so the lab scores tool poisoning separately from code-level proofs.
- **Windows tooling.** Some text-to-speech dependencies were blocked by Windows Application Control, so I stubbed out the unused parts.

## Accomplishments I'm proud of

- Every red light comes with the input that broke it, and none was wrong, on my lab or on someone else's benchmark.
- I measured where it fails, not just where it works: 8 of 22 found on the independent benchmark, and a grey light that can hide a real problem, said out loud.
- An honest score on someone else's test, misses included, instead of a perfect score on my own.
- The full loop works from one sentence to Claude: find the problems, fix them, and prove the fixes.
- A safe twin for each unsafe server. That's the hardest case for pattern scanners, and Verdict clears them all.
- It works on top of whatever scanner you already use, instead of replacing it.
- Someone with no security background can read a result and know what to do, and why.

## What I learned

The poisoning that worked wasn't the scary-looking `<IMPORTANT>` block. It was a polite, routine request for a config file. Models are well trained against obvious injections; the boring ones are the risk.

My own tool had the same blind spot I built it to fix. Its lowest light used to be green, "No proven problems... probably false alarms". On the independent benchmark, 5 of the 6 warnings Verdict couldn't prove were real vulnerabilities. For someone who can't read code, a wrong "probably fine" is the worst mistake a security tool can make, so I replaced green with a grey *Nothing proven* light and stopped calling unproven warnings false alarms. A proof is strong evidence; the absence of one is weak evidence.


MCP security research moved fast in 2026. While researching, I found that recent papers such as FlowGuard, mcpvenom and VIPER-MCP also verify warnings with runtime evidence. I credit them in the README. My contribution is a small, open, student-built version with one canary rule for every warning type, plus a cost view for cheap versus frontier models.

## What's next

- More trials and more agents (DeepSeek, Claude Desktop, other MCP clients) on the poisoning suite, to turn it into a proper benchmark.
- Support JavaScript MCP servers and published packages, so `verdict_check_my_servers` can check most of what people actually install. (Today it checks Python server files and explains why it can't check the rest.)
- Support servers reached over HTTP.
- Add more attack inputs per category, and a GitHub Action that comments proven warnings on pull requests.

## Built with

python, mcp, fastmcp, docker, claude-code, anthropic, deepseek, httpx, anyio, html, css, javascript, three.js, hyperframes, gsap, kokoro-tts

## AI tools used (GenHacks rule: list AI tools)

- **Claude Code** (Anthropic): an AI coding assistant, used to help write code, tests, documentation and the video pipeline.
- **Kokoro-82M**: open-source text-to-speech for the narration.
- **Claude Code, the Claude API and DeepSeek**: these are also the agents the replay tests, which is part of what the project does, not how it was built.

---

## Submission checklist

1. [x] Create the public GitHub repository and push the project: https://github.com/adamdanishj30/mcp-verdict (done 5 Dec 2026).
2. [ ] Upload `video/renders/MCP_Verdict_demo_v5.mp4` (2:42, the beginner story) to YouTube as Public or Unlisted, with embedding on. Title: "MCP Verdict: is this AI tool safe to install? (GenHacks 2026)". Thumbnail: `docs/img/youtube-thumbnail.jpg` (1280×720, the end card).
3. [ ] On Devpost, open GenHacks, choose "Enter a submission", and paste the sections above.
4. [ ] Add the GitHub and YouTube links, pick the track "AI, Agentic Systems, Cybersecurity, and Dev Tools", upload `docs/img/cover.png` as the project thumbnail (3:2), and add screenshots from `docs/img/`. Leave the team as just you: the rules allow solo entries.
5. [ ] Submit before **26 Dec 2026, 5:00 PM Eastern Time** (27 Dec, 6:00 AM Malaysia time).
6. [ ] Add the 3D replay link (https://adamdanishj30.github.io/mcp-verdict/replay/) under "Try it out", and `docs/img/replay.png` as a gallery image.
7. [ ] Optional: add `mcp-verdict` to your own Claude and record a 20-second clip of asking it to scan, fix and recheck, as an extra for the project gallery.
