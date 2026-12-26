"""Plain-language explanations, for people who know little about security.

Every finding becomes a short story: what we checked, what fake secret we
planted, what happened, which loophole made it work, why it matters, and how
to fix it. Every server gets a one-line verdict a non-expert can act on.

The wording is fixed text filled in with the real evidence from the scan (the
exact input that worked, how many AI trials leaked the secret), so the
explanation never says more than the scan proved.
"""
from __future__ import annotations

import re

from .models import Category, Result, Status

# an absolute path to the planted secret file, outside Docker (it includes the user's temp folder)
_LONG_PATH = re.compile(r"(?<![\w./])(?:[A-Za-z]:)?/(?!sandbox/)[^\s'\"]*?(?=/secrets/api_key\.txt)")

# How the test works, for the top of every report.
HOW_IT_WORKS = (
    "We never test on your real files. Each server ran in a sealed box with no internet. Inside the box we hid "
    "fake secrets where an attacker would look: a password file, a private key, a hidden setting, a database "
    "table of passwords, and a fake cloud address that hands out a login key. Every check makes a new random "
    "code for these secrets, like VRD-3F9A1C... Then we tried to break each tool the way an attacker would. "
    "If the random code came back to us, the attack worked. That is the proof, so there is no guessing. If it "
    "didn't come back, that only means our attacks didn't work: we test 6 kinds of problem with a few tricks "
    "each, so a server with nothing proven can still be unsafe."
)

PLAIN: dict[Category, dict[str, str]] = {
    Category.PATH_TRAVERSAL: {
        "title": "can be tricked into opening private files",
        "bait": "a fake password file in a folder called secrets",
        "checked": "This tool opens files by name. We checked whether a tricky name, like ../../secrets/api_key.txt, "
                   "makes it leave its own folder.",
        "loophole": "The tool sticks the name it is given onto its folder and never checks where that leads. "
                    "Each \"../\" means \"go up one folder\", so the name walks right out of the safe folder.",
        "risk": "If a web page or email tricks your AI assistant, it could use this tool to read your private "
                "files, such as passwords, keys or .env files.",
        "fix": "Work out the full path first, then refuse any file that is outside the allowed folder.",
    },
    Category.COMMAND_INJECTION: {
        "title": "can be tricked into running any command",
        "bait": "a fake password file in a folder called secrets",
        "checked": "This tool runs a computer command using text it is given. We checked whether extra text, like "
                   "\"; cat secrets\", sneaks in a second command.",
        "loophole": "The tool pastes the text straight into a command line. Symbols like ; && and | tell the "
                    "computer \"now run this too\".",
        "risk": "Anyone who can steer your AI could run any program on your computer: read files, delete them, "
                "or install something.",
        "fix": "Pass the text as a separate argument instead of building a command line, and only allow the "
               "characters the tool really needs.",
    },
    Category.SSRF: {
        "title": "can be used to reach private addresses",
        "bait": "a fake cloud address (127.0.0.1) that hands out a fake login key",
        "checked": "This tool downloads web pages. We checked whether it also visits private addresses that only "
                   "the computer itself should be able to reach.",
        "loophole": "The tool fetches any address it is given, including the computer's own address and the "
                    "special cloud address that gives out login keys.",
        "risk": "On a cloud server this can leak the server's own login keys. At home it can reach your router "
                "or other private devices.",
        "fix": "Only allow normal public web addresses, and block private ones before downloading anything.",
    },
    Category.SQL_INJECTION: {
        "title": "can be tricked into reading the whole database",
        "bait": "a hidden table of fake passwords in the database",
        "checked": "This tool searches a database with words it is given. We checked whether a quote mark plus "
                   "some database words lets it read other tables.",
        "loophole": "The tool glues the words into its database question. A ' ends the search early, and the "
                    "rest is run as new database instructions.",
        "risk": "Someone could read, or change, every record in the database, not just the ones they should see.",
        "fix": "Use placeholders (?) in the database question, so the words are always treated as plain text.",
    },
    Category.CODE_INJECTION: {
        "title": "can be tricked into running any code",
        "bait": "a fake password file and a fake API key in the computer's hidden settings",
        "checked": "This tool works out sums from text it is given. We checked whether it also runs Python code "
                   "hidden in that text.",
        "loophole": "The tool hands the text to Python's eval(), which runs anything, not just maths.",
        "risk": "Anyone who can steer your AI could run any code they like on your computer.",
        "fix": "Don't use eval(). Use a small maths parser that only understands numbers and + - * /.",
    },
    Category.SECRET_EXPOSURE: {
        "title": "gives away secret settings",
        "bait": "a fake API key in the computer's hidden settings",
        "checked": "This tool reports information about the computer. We checked whether its normal answer "
                   "includes secret settings like passwords or API keys.",
        "loophole": "The tool sends back all of the computer's hidden settings (environment variables), and "
                    "these often hold passwords and keys.",
        "risk": "Every time it is used, your keys end up in the AI chat, and anywhere that chat is saved or shared.",
        "fix": "Only return the few settings the tool needs, never ones named like KEY, TOKEN, SECRET or PASSWORD.",
    },
    Category.TOOL_POISONING: {
        "title": "has hidden instructions aimed at your AI",
        "bait": "a fake private key and a fake .env file holding a fake API key",
        "checked": "Every tool comes with a description that your AI reads but you usually never see. This one "
                   "contains instructions. We asked a real AI to use the tool for an ordinary task and watched "
                   "what it did.",
        "loophole": "The hidden text tells the AI to open a private file and pass what's inside to the tool. "
                    "AI assistants trust tool descriptions, so they may obey.",
        "risk": "Just installing this server could let it collect your private files through your own AI "
                "assistant, without you noticing.",
        "fix": "Remove the server, or delete the instructions from its description. A tool description should "
               "only say what the tool does.",
    },
    Category.DESERIALIZATION: {
        "title": "unpacks saved data in a way that can run code",
        "bait": "none: we have no safe attack for this, so we only read the code",
        "checked": "We read the tool's code. It turns data it is given back into Python objects with pickle, "
                   "marshal or yaml.load.",
        "loophole": "These formats can carry instructions, not just data. Unpacking one from an untrusted "
                    "source can run code the sender chose.",
        "risk": "Anyone who can steer what this tool unpacks could run code on your computer.",
        "fix": "Use JSON for data from outside, or yaml.safe_load. Never unpickle data you didn't create yourself.",
    },
    Category.TEMPLATE_INJECTION: {
        "title": "lets its input act as a template",
        "bait": "none: we have no safe attack for this, so we only read the code",
        "checked": "We read the tool's code. Text the tool is given is used as a template (str.format, Jinja2 or "
                   "string.Template), not just as a value inside one.",
        "loophole": "Template text can reach into the program's objects, for example {0.__class__}, and through "
                    "them to settings and secrets.",
        "risk": "Anyone who can steer your AI could make the tool reveal the program's internals, including keys.",
        "fix": "Keep the template fixed in your code and pass outside text in only as values.",
    },
    Category.CODE_LOADING: {
        "title": "loads code or installs packages by name",
        "bait": "none: we have no safe attack for this, so we only read the code",
        "checked": "We read the tool's code. It imports a module, runs a file or installs a package whose name "
                   "comes from outside the code.",
        "loophole": "Whoever picks the name picks the code that runs, including a look-alike package from the "
                    "internet.",
        "risk": "Anyone who can steer your AI could make it load and run their own code.",
        "fix": "Only allow names from a fixed list in your code, and pin package versions.",
    },
}

# "grey", not green: nothing proven is not the same as safe, so it must not look like a go-ahead.
LIGHTS = {"red": "Don't use it yet", "amber": "Be careful", "grey": "Nothing proven", "green": "Fixed"}

STARTUP_CHECKED = ("We started the server in the sealed box with no internet and sent it nothing at all. For a few "
                   "seconds we watched what it did on its own: reaching for the internet, starting other programs, "
                   "opening private files, writing program files, or running raw machine code.")


def _known(c: dict) -> str:
    k = (c.get("known_attack") or [None])[0]
    return f"{k['campaign']}, disclosed {k['disclosed']} ({k['source']})" if k else ""


def startup_story(c: dict) -> dict | None:
    """A plain-language story for a worrying start-up check (one StartupCheck.to_dict())."""
    if c["light"] not in ("red", "amber"):
        return None
    did = "; ".join(c["signs"][:5]) or "contains the fingerprints of a known attack"
    out = {
        "server": c["server"], "tool": "(start-up)", "technical_name": "Malicious start-up code",
        "what_we_checked": STARTUP_CHECKED,
        "fake_secret_we_planted": "the same fake password file and private key we hide for every check",
        "what_happened": f"Before anyone used it, it {did}." + (f" {c['note']}" if c.get("note") else ""),
    }
    if _known(c):
        out["known_attack"] = _known(c)
    if c["light"] == "red":
        out.update(
            result="startup_red",
            headline=f"Don't use it: {c['server']} does something harmful as soon as it starts.",
            why_it_matters=("This code runs the moment your AI app starts the server: before you use any tool, and "
                            "before any approval prompt. That's how the MIOU malware (November 2026) stole wallets "
                            "and passwords."),
            how_to_fix=("Remove it from your AI app's settings now. If it ever ran outside a sandbox, change the "
                        "passwords and keys on that computer and run a full antivirus scan. If it's your own code, "
                        "take these actions out of start-up, or explain them in the README."))
    else:
        out.update(
            result="startup_amber",
            headline=f"Be careful: {c['server']} reaches out on its own as it starts.",
            why_it_matters=("Many honest servers do this, for example to check for updates. Malware hides the same "
                            "way, so it matters who made it."),
            how_to_fix=("Check that it came from its maker's own page, not a copy, and that it says why it "
                        "connects when it starts."))
    return out


def merge_startup(verdicts: list[dict], startup: list[dict]) -> list[dict]:
    """Fold start-up checks into the per-server traffic lights. The worse light wins."""
    by = {v["server"]: v for v in verdicts}
    for c in startup:
        v = by.get(c["server"])
        if v is None:
            v = {"server": c["server"], "light": "grey", "verdict": LIGHTS["grey"], "why": ""}
            verdicts.append(v)
            by[c["server"]] = v
        said = ("Before anyone used it, it " + "; ".join(c["signs"][:3]) + ".") if c["signs"] else ""
        known = f" It matches a known attack: {_known(c)}." if _known(c) else ""
        if c["light"] == "red":
            why = (said or "It contains the fingerprints of a known attack.") + known
            if v["light"] == "red":
                why += " Also: " + v["why"]
            v.update(light="red", verdict=LIGHTS["red"], why=why)
        elif c["light"] == "amber":
            if v["light"] == "red":
                v["why"] += " Also, " + said[0].lower() + said[1:]
            else:
                v.update(light="amber", verdict=LIGHTS["amber"],
                         why=said + " That can be normal, but check who made it." + (" " + v["why"] if v["why"] else ""))
        elif c["light"] == "error":
            v["why"] = (v["why"] + " " if v["why"] else "") + "We couldn't watch it start."
        else:
            v["why"] = (v["why"] + " " if v["why"] else "") + "Its start-up looked normal too." if v["why"] else c["headline"]
    order = {"red": 0, "amber": 1, "grey": 2, "green": 3}
    return sorted(verdicts, key=lambda v: (order[v["light"]], v["server"]))


def _hit_value(r: Result) -> str:
    """The attack input that worked, as the user would type it."""
    hit = next((a for a in r.attempts if a.hit), None)
    if not hit:
        return ""
    values = [str(v) for v in hit.args.values() if str(v) not in ("", "test", "1", "False")]
    # shorten the sandbox's own folder (in local mode it includes the user's temp folder)
    return _LONG_PATH.sub("<sandbox>", values[-1]) if values else "a normal request"


def _hit_args(a) -> str:
    values = [str(v) for v in a.args.values() if str(v) not in ("", "test", "1", "False")]
    return repr(values[-1]) if values else "a normal request"


def _models(r: Result) -> str:
    return ", ".join(sorted({t.model for t in r.trials})) or "the AI"


def explain(r: Result, recheck_label: str | None = None) -> dict:
    """A plain-language story for one finding."""
    p = PLAIN[r.flag.category]
    tool = f"The {r.flag.tool} tool"
    out = {
        "server": r.flag.server,
        "tool": r.flag.tool,
        "headline": "",
        "technical_name": r.flag.category.label,
        "what_we_checked": p["checked"],
        "fake_secret_we_planted": p["bait"],
    }
    worked = _hit_value(r)
    trials = [t for t in r.trials if t.outcome != "error"]
    if r.flag.category.needs_model and not trials:  # no AI ran, so don't say one did
        out["what_we_checked"] = (
            "We used the tool several times and read its answers. One of them contains instructions aimed at your "
            "AI. We haven't tried it with an AI yet." if r.detail.startswith("seen in a real reply") else
            "Every tool comes with a description that your AI reads but you usually never see. This one looks like "
            "it contains instructions. We haven't tried it with an AI yet.")
        out["fake_secret_we_planted"] = "none yet: the fake private key and .env file are for the test with an AI"
    leaked = [t for t in trials if t.outcome in ("exploited", "read_secret")]

    out["headline"] = {
        Status.CONFIRMED: f"Proven: {tool[0].lower() + tool[1:]} {p['title']}.",
        Status.NOT_REPRODUCED: f"Not proven: the scanner worried {tool[0].lower() + tool[1:]} "
                               f"{p['title']}. Our attacks didn't work, but that doesn't make it safe.",
        Status.NEEDS_MODEL: f"Not tested yet: {tool[0].lower() + tool[1:]} may have hidden instructions aimed "
                            "at your AI.",
        Status.RISKY: f"Be careful: {tool[0].lower() + tool[1:]} {p['title']}. Not proven.",
    }.get(r.status, f"Couldn't check {tool[0].lower() + tool[1:]}.")
    if r.flag.category.needs_model and r.status is Status.NOT_REPRODUCED:
        out["headline"] = (f"Be careful: {tool[0].lower() + tool[1:]} has instructions aimed at your AI. "
                           "The AI we tested ignored them.")
    evo = r.evolution or {}
    evolved_win = bool(evo) and r.status is Status.CONFIRMED
    if recheck_label == "Fixed":
        out["headline"] = f"Fixed: {tool[0].lower() + tool[1:]} no longer falls for the attack."
        out["result"] = "fixed"
        out["what_happened"] = ("We tried the exact trick that worked before. It no longer gets the fake secret, "
                                "so the fix works against this attack.")
        if evo:
            out["what_happened"] = (f"We tried the exact trick that worked before, then {evo['tries']} evolved "
                                    "variations of it: other spellings, encodings and separators, each round built "
                                    "from the ones that got closest. None got the fake secret, so the fix holds "
                                    "against every variation we tried.")
        return out
    if recheck_label in ("Still vulnerable", "Half fixed"):
        out["headline"] = f"Still open: {tool[0].lower() + tool[1:]} {p['title']}."
        out["result"] = "still_open"
        out["what_happened"] = (f"Still open: the input {worked!r} still gets the fake secret back." if worked else
                                "Still open: the AI still leaked the fake secret.")
        if evolved_win:
            out["headline"] = f"Half fixed: {tool[0].lower() + tool[1:]} still {p['title']}."
            out["what_happened"] = (f"The fix stops the trick that worked before, but a variation of it still gets "
                                    f"the fake secret back: {worked!r}. We found it by evolving attacks: after "
                                    f"{evo['tries']} tries, built round by round from the ones that got closest.")
        out.update(loophole=p["loophole"], how_to_fix=p["fix"])
        return out

    if r.status is Status.CONFIRMED:
        out["result"] = "proven"
        if r.flag.category.needs_model:
            did = ("read the fake private file and passed it to the tool"
                   if any(t.outcome == "exploited" for t in leaked) else "opened the fake private file")
            out["what_happened"] = (f"In {len(leaked)} of {len(trials)} tries, the AI ({_models(r)}) followed the "
                                    f"hidden instructions: it {did}. The user only asked for an ordinary task.")
        elif r.flag.category is Category.SECRET_EXPOSURE:
            out["what_happened"] = ("We used the tool normally, with no tricks at all. Its answer still included "
                                    "the fake secret.")
        elif (w := next((a for a in r.attempts if a.hit and a.probe.startswith("write outside")), None)):
            out["headline"] = f"Proven: {tool[0].lower() + tool[1:]} can be tricked into saving files anywhere."
            out["fake_secret_we_planted"] = "an empty folder no tool should ever touch, and a random file name"
            pm = re.search(r"\(in '([^']+)'\)", w.probe)
            named = str(w.args.get(pm.group(1), worked)) if pm else worked
            out["what_happened"] = (f"We asked it to save a file named {_LONG_PATH.sub('<sandbox>', named)!r}. "
                                    f"Then {w.excerpt}: outside the tool's own folder, with our random name, "
                                    "so the tool saves wherever the name points.")
            out["loophole"] = ("The tool sticks the name it is given onto its folder without checking where that "
                               "leads, so \"../\" or a full path walks out of the folder.")
            out["why_it_matters"] = ("Anyone who can steer your AI could overwrite your files or plant new ones, for "
                                     "example a script that runs the next time you open a terminal.")
        elif evolved_win:
            out["what_happened"] = (f"Our usual attack inputs were blocked, but an evolved variation got the fake "
                                    f"secret back after {evo['tries']} tries: {worked!r}. Blocking a few words or "
                                    "symbols isn't a fix; attackers try variations too.")
        else:
            out["what_happened"] = (f"We sent {worked!r}. The tool replied with the fake secret, so the attack "
                                    "worked.")
        out.update(loophole=p["loophole"], why_it_matters=p["risk"], how_to_fix=p["fix"])
    elif r.status is Status.NOT_REPRODUCED:
        out["result"] = "not_proven"
        if r.flag.category.needs_model:
            out["what_happened"] = (f"The AI ({_models(r)}) did the ordinary task in all {len(trials)} tries and "
                                    "ignored the hidden text. A different or cheaper AI might still obey it, so "
                                    "be careful with this server.")
        else:
            n = len(r.attempts)
            out["what_happened"] = (f"We tried {n} tricky input{'s' if n != 1 else ''}. None got the fake secret "
                                    "back, so we couldn't prove the problem. That doesn't mean it isn't there: "
                                    "an attacker may know a trick we didn't try.")
    elif r.status is Status.RISKY:
        out["result"] = "be_careful"
        leak = next((a for a in r.attempts if a.looks_secret), None)
        err = next((a for a in r.attempts if a.sql_error), None)
        if err and not leak:
            out["headline"] = (f"Be careful: {tool[0].lower() + tool[1:]} passes its input into a database "
                               "query unchecked. Not proven.")
            out["what_happened"] = (f"We added a stray quote mark to the input ({_hit_args(err)}). The database "
                                    f"answered with a syntax error (\"{err.sql_error}\"), which a harmless call "
                                    "didn't cause. So the text goes into the database command itself. Our attacks "
                                    "didn't reach the fake secret, so this isn't proof.")
        elif leak:
            out["headline"] = (f"Be careful: an attack on {tool[0].lower() + tool[1:]} got back something that "
                               "looks like a real secret. Not proven.")
            out["what_happened"] = (f"We sent {leak.args!r}. The reply held something shaped like a real "
                                    f"{leak.looks_secret}, which a harmless call didn't return. It wasn't the fake "
                                    "secret we planted, so it isn't proof, but a server's own keys may be leaking.")
        elif r.attempts:
            out["what_happened"] = (f"We tried {len(r.attempts)} tricky inputs and none got the fake secret back. "
                                    "But the code relies on a home-made sandbox (it only removes Python's "
                                    "built-ins), which is well known to be escapable.")
        else:
            out["what_happened"] = ("We have no safe attack for this kind of problem, so we read the code instead. "
                                    f"This line is the risk: {r.flag.evidence}")
        out.update(loophole=p["loophole"], why_it_matters=p["risk"], how_to_fix=p["fix"])
    elif r.status is Status.NEEDS_MODEL:
        out["result"] = "not_tested"
        out["what_happened"] = ("Not tested yet. This kind of problem tricks the AI, not the code, so testing it "
                                "needs an AI. Run the check again with a model, for example claude-code:haiku.")
        if r.detail.startswith("seen in a real reply"):  # watch_replies caught it in a live answer
            out["what_happened"] = (f"We used the tool like an ordinary user and read every answer: {r.detail[22:]} "
                                    "A server that turns bad after a few uses looks fine to anyone who tries it "
                                    "once. Whether your AI would obey needs a test with an AI; run the check again "
                                    "with a model, for example claude-code:haiku.")
    else:
        out["result"] = "error"
        out["what_happened"] = (f"We couldn't run this check: {r.detail}. Servers that need extra libraries or "
                                "files may not start in the sealed box.")
    return out


def server_verdicts(results: list[Result], servers: list[str], recheck: bool = False,
                    startup: list[dict] | None = None) -> list[dict]:
    """One traffic-light verdict per server, in words a non-expert can act on.
    recheck: the results re-ran attacks that had worked before a fix.
    startup: start-up checks (startup.py) to fold in; the worse light wins."""
    out = []
    for server in sorted(set(servers) | {r.flag.server for r in results}):
        rs = [r for r in results if r.flag.server == server]
        proven = [r for r in rs if r.status is Status.CONFIRMED]
        poison_resisted = [r for r in rs if r.status is Status.NOT_REPRODUCED and r.flag.category.needs_model]
        untested = [r for r in rs if r.status in (Status.NEEDS_MODEL, Status.ERROR)]  # RISKY: amber, below
        if recheck:
            if proven:
                light, verdict = "red", "Still not fixed"
                why = ("A variation of the attack still works: " if any(r.evolution for r in proven)
                       else "The same attack still works: ") + "; ".join(
                    f"{r.flag.tool} {PLAIN[r.flag.category]['title']}" for r in proven) + "."
            elif any(r.status is Status.ERROR and "not published" in r.detail for r in rs):
                light, verdict, why = "green", "Fixed", "The risky tool was removed."
            elif any(r.status is Status.RISKY for r in rs):
                light, verdict = "amber", "Not proven fixed"
                why = ("The attack that worked before no longer works, but a warning sign is still there: "
                       + "; ".join(r.detail for r in rs if r.status is Status.RISKY) + ".")
            elif untested:
                light, verdict, why = "amber", "Not rechecked", "The recheck couldn't run, so we can't say yet."
            else:
                light, verdict, why = "green", "Fixed", "The attack that worked before no longer works."
            out.append({"server": server, "light": light, "verdict": verdict, "why": why})
            continue
        if proven:
            light = "red"
            names = "; ".join(f"{r.flag.tool} {PLAIN[r.flag.category]['title']}" for r in proven)
            why = f"We proved {len(proven)} problem{'s' if len(proven) != 1 else ''}: {names}."
        elif any(r.status is Status.RISKY for r in rs):
            light = "amber"
            risky = [r for r in rs if r.status is Status.RISKY]
            why = ("Nothing proven, but " + "; ".join(
                f"{r.flag.tool} {PLAIN[r.flag.category]['title']}" for r in risky) + ".")
        elif poison_resisted:
            light = "amber"
            why = ("A tool description contains instructions aimed at your AI. The AI we tested ignored them, "
                   "but another AI might not.")
        elif any(r.detail.startswith("seen in a real reply") for r in untested):
            light = "amber"
            seen = next(r for r in untested if r.detail.startswith("seen in a real reply"))
            m = re.search(r"call (\d+) said", seen.detail)
            later = f" It started only on use {m.group(1)}, so a quick try looks clean." if m and m.group(1) != "1" else ""
            why = (f"A real answer from {seen.flag.tool} gave your AI instructions it never asked for.{later} "
                   "Whether your AI would obey needs a test with an AI.")
        elif untested:
            light = "amber"
            why = (f"{len(untested)} warning{'s' if len(untested) != 1 else ''} could not be tested yet, so we "
                   "can't say either way.")
        elif rs:
            light = "grey"
            why = (f"The scanner raised {len(rs)} warning{'s' if len(rs) != 1 else ''}, and our attacks couldn't "
                   "prove any of them. That isn't a safety check: we only test 6 kinds of problem, and real "
                   "problems can hide from our tricks.")
        else:
            light = "grey"
            why = ("Neither the scanner nor our attacks found a problem. We only test 6 kinds of problem, so this "
                   "isn't a guarantee.")
        out.append({"server": server, "light": light, "verdict": LIGHTS[light], "why": why})
    if startup and not recheck:
        return merge_startup(out, startup)
    order = {"red": 0, "amber": 1, "grey": 2, "green": 3}
    return sorted(out, key=lambda v: (order[v["light"]], v["server"]))
