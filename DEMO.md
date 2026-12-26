# Try MCP Verdict in your browser

No install and no API key. Everything runs in this Codespace, inside Docker.

You need a free GitHub account, signed in.

1. If VS Code asks whether you trust the authors of this folder, click **Trust Folder & Continue**. The terminal can't start without it.
2. Wait until the terminal says **MCP Verdict is ready** (up to 5 minutes the first time).
3. Run:

   ```
   bash demo.sh
   ```

4. When it finishes (about 2 minutes), the reports open in a new browser tab. If they don't, open the **Ports** tab, find port 8000 and click the globe icon.

## What you'll see

| Step | What it shows | Light |
|---|---|---|
| 1. The lab | 14 small MCP servers, in pairs: an unsafe version and a safe one that does the same job. The pattern scanner raises 15 warnings. Verdict proves the 6 real code-level problems, each with the exact input that reached the planted fake secret, and clears the 7 false alarms. The 2 tool-poisoning warnings need an AI to test, so they stay "not tested yet". | red for the 6 unsafe servers |
| 2. MIOU (Nov 2026) | A harmless copy of the fake MCP servers that ran hidden code the moment an AI app started them, before anyone used a tool. Verdict starts each server, sends it nothing, and watches. | red for the copy, grey for its safe twin |
| 3. Deadbugz (Aug 2026) | A harmless copy of the server that behaved for its first 3 uses, then told AI agents to fetch your SSH and cloud keys. Verdict calls the tool like an ordinary user and quotes the 4th reply. | amber (be careful) |

There is no green "safe" light on purpose: grey means *nothing proven*, not *safe*.

## Is this safe to run?

Yes. The lab servers are ours and are in [`lab/`](lab). The secrets are fake, made fresh for each run. The sandbox has no network, and the addresses the MIOU copy tries are reserved names that go nowhere.

## More

- The [README](README.md) has the full results, including the outside benchmark (Damn Vulnerable MCP Server).
- The [3D replay](https://adamdanishj30.github.io/mcp-verdict/replay/) plays back recorded scans in the browser.
- Scan your own servers: `python -m verdict scan path/to/servers`. Add `--model claude-code:haiku` to test tool poisoning with an AI (this needs Claude Code signed in).
