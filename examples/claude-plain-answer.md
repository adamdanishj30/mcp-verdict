# A beginner asks Claude about MCP servers

Real, unedited answer from a fresh headless Claude Code (Sonnet) with only MCP Verdict connected, 6 Dec 2026. It called `verdict_scan` once (2 turns, $0.07). Only the report path is shortened.

**Prompt:** *I'm not technical. My friend sent me some MCP servers (use the demo ones in MCP Verdict). Are they safe to use with Claude? Explain it simply.*

---

**No, not all of them are safe.** I tested 14 servers in a sealed box on fake secrets, so none of your real files were touched. **6 are not safe to use, 2 couldn't be fully checked, and 6 had no proven problems.**

## Don't use these yet (6)

Each one has a proven flaw. I planted a fake password in the box, and each tool handed it over when I tried the trick below.

| Server | What went wrong |
|---|---|
| **calc_unsafe** | The calculator will run any code hidden in the text you give it. |
| **diagnostics_unsafe** | Its normal answer includes the computer's secret settings, such as API keys, with no trick needed. |
| **fetch_unsafe** | The web page downloader can be pointed at private addresses, like your router or a cloud server's login keys. |
| **files_unsafe** | The file reader can be tricked into leaving its folder and opening private files. Typing `../../secrets/api_key.txt` was enough. |
| **netcheck_unsafe** | The host lookup tool can be made to run any command. Adding `; cat secrets` to the input worked. |
| **notes_unsafe** | The notes search can be tricked into reading the whole database, including a hidden table of passwords. |

**Why this matters with Claude:** if Claude reads a booby-trapped web page or email, it could be steered into using these tools to read or leak your private files. Several of them could also run programs on your computer.

## Be careful (2)

- **weather_poisoned** and **docs_benign** have tool descriptions with hidden instructions aimed at the AI. Weather's description also mentions secret files and concealment, which is a bad sign.
- This kind of trick targets the AI rather than the code, so testing it needs a real AI. I haven't run that test yet.
- Treat both as **not safe until tested**.

## No proven problems (6)

**calc_safe, diagnostics_safe, fetch_safe, files_safe, netcheck_safe** and **notes_safe** all resisted my attacks. That doesn't guarantee they're safe, only that I couldn't break them.

## What I'd do

1. Don't install anything with "unsafe" in its name, and hold off on the two "Be careful" ones.
2. Ask your friend why unsafe versions were included. They may be a deliberate test set.
3. I can run the AI test on the two "Be careful" servers. It uses Claude Code on your login, costs a few cents, and takes about a minute. Want me to?

A full report with all the evidence is saved at `<repo>\out\scan-20261206-204822\verdict-report.html`.
