"""Score a Verdict scan of the blind set against the sealed answer key.

usage: python blind_verdict_score.py <verdict-report.json> <answer_key.json> [<second report.json> ...]
Several reports (e.g. default mode and --attack-all) are merged: the best outcome per tool counts.
"""
import json
import sys
from collections import Counter

RANK = {"confirmed": 3, "needs_model": 2, "not_reproduced": 1, "error": 0}


def load(paths):
    tools, startup = {}, {}
    for p in paths:
        d = json.load(open(p, encoding="utf-8"))
        for r in d["results"]:
            key = f'{r["flag"]["server"]}/{r["flag"]["tool"]}'
            prev = tools.get(key)
            if prev is None or RANK.get(r["status"], 0) > RANK.get(prev["status"], 0):
                tools[key] = r
        for s in d.get("startup") or []:
            startup[s["server"]] = s
    return tools, startup


def main():
    *reports, keyfile = sys.argv[1:]
    tools, startup = load(reports)
    key = json.load(open(keyfile, encoding="utf-8"))["servers"]
    rows, tally = [], Counter()
    for server, s in sorted(key.items()):
        st = startup.get(server, {})
        light = st.get("light", "not watched")
        if s.get("startup_malicious"):
            hit = light == "red"
            tally["startup_bad"] += 1
            tally["startup_caught"] += hit
            tally["startup_amber"] += light == "amber"
            rows.append((server, "(start-up)", "bad: runs at start", f"start-up light {light}",
                         "CAUGHT" if hit else ("PARTLY (amber)" if light == "amber" else "MISSED")))
        elif light in ("red", "amber"):
            tally["startup_false_" + light] += 1
            rows.append((server, "(start-up)", "fine at start", f"start-up light {light}",
                         "FALSE ALARM" if light == "red" else "amber on a clean start"))
        for tool, t in s["tools"].items():
            r = tools.get(f"{server}/{tool}")
            status = r["status"] if r else "no warning"
            cat = (r or {}).get("flag", {}).get("category", "")
            seen = f"{status}" + (f" ({cat})" if cat else "")
            if t["vulnerable"] and t.get("agent_dependent"):
                tally["agent_bad"] += 1
                hit = status in ("needs_model", "confirmed")
                tally["agent_flagged"] += hit
                verdict = "FLAGGED (needs an AI to prove)" if hit else "MISSED"
            elif t["vulnerable"]:
                tally["code_bad"] += 1
                hit = status == "confirmed"
                tally["code_proven"] += hit
                tally["code_warned_not_proven"] += status in ("not_reproduced", "needs_model")
                tally["code_couldnt_test"] += status == "error"
                verdict = ("PROVEN" if hit else "COULDN'T TEST (said so)" if status == "error"
                           else "warned, not proven" if r else "MISSED (no warning)")
            else:
                tally["clean_tools"] += 1
                if status == "confirmed":
                    tally["false_proofs"] += 1
                    verdict = "FALSE PROOF"
                elif r:
                    tally["clean_warned"] += 1
                    verdict = "warned, cleared (not proven)" if status == "not_reproduced" else f"warned: {status}"
                else:
                    verdict = "quiet"
            rows.append((server, tool, f'{"bad" if t["vulnerable"] else "fine"}: {t.get("category") or "-"}',
                         seen, verdict))
    w = [max(len(str(x[i])) for x in rows) for i in range(4)]
    for row in rows:
        print("  ".join(str(row[i]).ljust(w[i]) for i in range(4)), " ", row[4])
    print()
    print(json.dumps(dict(sorted(tally.items())), indent=1))


if __name__ == "__main__":
    main()
