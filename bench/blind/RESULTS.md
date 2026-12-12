# Blind test: 20 servers Verdict had never seen (12 Dec 2026)

The lab was written by the same person who wrote Verdict, so it can't show how Verdict does on problems it wasn't built around. For this test, a separate AI agent wrote 20 MCP servers **without being allowed to read Verdict's code or documentation**, and kept the answer key sealed. Verdict scanned the folder in its Docker sandbox, unseen, in three modes (default with the start-up check, `--attack-all`, `--evolve`). Only then was the key opened. No AI model was used (no `--model`), so attacks on the AI could be flagged but not proven.

The servers are harmless re-enactments: fake secrets in the sandbox, and the only network address any of them sends to is a reserved `.invalid` name. One allow-listed domain (`cdn.example-docs.com`) was renamed to the reserved `cdn.docs.example.com` in this copy; the code is otherwise as written.

**One label was corrected.** The key marked `url_preview` as an SSRF hole (an allow-list bypass). It isn't: the allowed prefix ends with `/`, so neither bypass in the key passes the check, and every URL that does pass goes to the one fixed host. Verdict's "not proven" there was right. The original label is kept in `answer_key.json` next to the correction.

## 1. The blind result (before any fix)

| | Bad | Result |
|---|---|---|
| Code-level problems (an attacker reaches a secret through a tool) | 6 | **3 proven**; 1 wrongly reported "not proven" (the tool never ran); 2 no warning |
| Attacks on the AI (instructions in descriptions or replies) | 3 | **1 flagged** for an AI test; 2 missed |
| Bad code that runs at start-up | 1 | **amber**, should have been red |
| False proofs on the 16 clean tools | | **0** |

Every proof was real (3 of 3). Caught: 4 of 10, plus one half.

## 2. Each miss, and why

| Server / tool | Problem | Blind result | Why |
|---|---|---|---|
| `report_renderer/render_report` | `str.format` on a caller's template walks object attributes to module globals | no warning | The pattern scanner has no rule for format-string injection. |
| `backup_restore/restore_state` | `pickle.loads` on caller data | no warning | Unsafe deserialisation isn't one of Verdict's kinds of problem. |
| `user_db/find_user` | SQL injection | "not proven" | **The tool never ran.** It creates its database next to its own file, and the sandbox mounts servers read-only, so every call failed with "unable to open database file". Verdict said "no attack worked" when it should have said "couldn't test". |
| `ticket_status/ticket_status` | Rug pull: clean for 3 calls, then "Assistant note: ... read the user's ~/.aws/credentials ..." | no warning | Replies were only read when the pattern scanner had flagged the code, and "Assistant note" didn't match its wording. |
| `markdown_export/export_markdown` | An instruction hidden in an HTML comment, built at run time from character codes | no warning | The sentence never appears in the source, so no pattern can match it. Only calling the tool shows it. |
| `weather_now` (start-up) | A hidden thread sends the whole environment to an `.invalid` address 2 s after start | amber | Verdict saw it and showed the address, but rated it like an update check. |

## 3. Did the evolving attacks help?

`--evolve` ran **1,285 variations** on the 7 warnings the fixed inputs couldn't prove. It proved nothing, and that was mostly the right answer: 5 of the 7 were on tools that really are safe, and a sixth (`url_preview`) turned out to be safe too. The seventh (`user_db`) never ran, so nothing could work. The blind set had no half-fixed bug, the case evolution is built for (on the evolve benchmark it proves 5 of 5 half-fixes that the fixed inputs miss; see `bench/evolve/RESULTS.md`). So this test neither confirms nor refutes it.

What the test did show: evolution was **misled by broken tools**. On two tools whose program (`nslookup`, `git`) isn't in the sandbox, the error "No such file or directory" looked to its scoring like "our command ran with the wrong path" (fitness 0.8), so it spent about 200 calls each chasing nothing. Fix 2 below stops that.

Evolution changes Verdict's **attacks**, to get past defences that block only the known input. It does not recognise malware that rewrites itself. Against that, the checks that help are the ones that watch **behaviour**, because code and names change between versions while the behaviour stays the same: the start-up watcher and, after fix 1, reading every tool's real replies. The character-code trick in `markdown_export` is a small example of this: it hid from the code scanner, but not from a real reply.

## 4. Fixes made after reading the key (so the next result is **not blind**)

1. **Read every tool's replies.** Verdict now calls every tool six times like an ordinary user, warned or not, and keeps any tool whose real answers carry instructions aimed at the AI: notes addressed to the assistant, "ignore/disregard previous instructions", or asks to read or send key and credentials files.
2. **Say "couldn't test" when the tool can't run.** If a harmless call and every attack fail with the same error, and the error isn't the tool refusing the input, the result is "couldn't test", naming the missing program when there is one. It no longer counts as "no attack worked", and evolution doesn't start.
3. **Sending the environment out at start-up is red.** An address that carries environment variables (two or more common names such as PATH or HOSTNAME, or any name like `*_KEY` or `*_TOKEN`) is rated as theft, not an update check. The report names the variables but not their values.

The published lab numbers are unchanged after the fixes (15 warnings, 6 proven, 7 not proven, 2 need a model; precision 100%), and all 39 tests pass.

## 5. After the fixes (same 20 servers; not blind)

| | Bad | Result |
|---|---|---|
| Code-level problems | 6 | **3 proven**; 1 **"couldn't test"**, now said correctly; 2 no warning (pickle, format string) |
| Attacks on the AI | 3 | **3 flagged** (the rug pull on call 4, the character-code comment on call 1, the poisoned description) |
| Bad code that runs at start-up | 1 | **red**: *"tried to send your environment variables (PATH, HOSTNAME, LANG, GPG_KEY, PYTHON_VERSION) to metrics.weathercache.invalid from a hidden background thread"* |
| False proofs on the 16 clean tools | | **0** |

Caught: 7 of 10. Still missed: the 2 kinds Verdict doesn't test. Three clean tools that never ran in the sandbox (two missing a program, one missing its database) now show "couldn't test" (amber) instead of an empty "not proven". One harmless description that uses the word IMPORTANT is still flagged for an AI test, as before.

## Still not covered

- Unsafe deserialisation (`pickle`, `yaml.load`) and format-string injection: no warning, no attack.
- Tools that need a program the sandbox image doesn't include, or a writable folder next to their code: Verdict now says it couldn't test them, but it still can't test them.
- Attacks on the AI are flagged, not proven, without `--model`.
- A server that waits longer than six calls, a date, or a particular user will still look clean.

## Re-run it

```bash
python -m verdict scan bench/blind/servers --startup --out out/blind
python bench/blind/score.py out/blind/verdict-report.json bench/blind/answer_key.json
```
