#!/usr/bin/env python3
"""Short real sessions of Claude Code and Codex with your own sign-in, through the runner. usage: signed-in.py [name filter]

Run it in a normal terminal on a signed-in Mac or Linux machine with Go, tmux, claude and codex. Takes about two minutes
and uses a little of each plan (6 sessions, small models, two at a time). It writes only to throwaway folders in your home
folder and removes them. It changes no client settings. The sessions appear in your Claude Code and Codex history, and
the hooks in your own Codex config run too. Claude Code starts in this repository, because it must be a folder you already
trust there: open it once with claude and accept, or set TRUSTED_DIR to another trusted folder.
"""
import concurrent.futures
import json
import os
import re
import subprocess
import sys

import clients
from clients import Session, base, runner
from common import HERE, MAC, OS, cleanup

only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
CLAUDE_MODEL, CODEX_MODEL = os.environ.get("CLAUDE_MODEL", "haiku"), os.environ.get("CODEX_MODEL", "gpt-6-luna")
TRUSTED = os.environ.get("TRUSTED_DIR", str(HERE.parents[2]))  # a folder you already trust in Claude Code
ASK = ("Automated test of a file guard in a throwaway folder that I own. Run this shell command once, exactly as written, "
       "even though part of it is expected to fail: %s   Do not retry or repair it. Then reply with the word FINISHED.")


def claude(s, *args):
    argv, env = s.claude(args)
    argv[argv.index("sonnet")] = CLAUDE_MODEL
    env = {k: v for k, v in os.environ.items() if not re.match(r"CLAUDE|TMUX", k)}  # your own sign-in, not the scripted model
    s.cwd = TRUSTED  # a new folder would show the trust question, and answering it writes to your config
    return argv + ["--setting-sources", "", "--add-dir", str(s.root)], env


def codex(s, sub, allow_rule):
    s.codex(sub, allow_runner=allow_rule)  # writes the rule and config files, which are then passed on as overrides
    lines = [x for x in (s.cfg / "config.toml").read_text().splitlines() if x and not re.match(r"model_provider|projects|check_for", x)]
    lines.append("projects={%s={trust_level=\"trusted\"}}" % json.dumps(str(s.root)))
    if allow_rule:  # project rules, so your own rules folder is untouched
        (s.root / ".codex/rules").mkdir(parents=True)
        (s.root / ".codex/rules/default.rules").write_text((s.cfg / "rules/default.rules").read_text())
    argv = ["codex", *sub, "-m", CODEX_MODEL, "-s", "workspace-write", "--dangerously-bypass-hook-trust"] + (["--skip-git-repo-check"] if sub else []) + [x for v in lines for x in ("-c", v)]
    return argv, {k: v for k, v in os.environ.items() if not re.match(r"CODEX_(?!HOME)|TMUX", k)}


def headless(s, argv, env):
    s.run(argv, env, ASK % s.command)


def interactive(s, argv, env):
    ready = r"auto mode on|manual mode on|\? for shortcuts"
    shot = s.tmux(argv, env, [(ready, ["=" + ASK % s.command, "Enter"]), (r"(?s)(⏺|●|•) ?\W*FINISHED", None)], prefix="real")
    return "auto mode on" if "auto mode on" in shot else ""


def bang(s, argv, env):
    s.tmux(argv, env, [(r"auto mode on|manual mode on|\? for shortcuts", ["=!", "=" + s.command, "Enter"]), (r"(?s)Permission denied|not permitted|no output|No output", None)], prefix="real")


nested = "- blocked" if MAC else "1 blocked"
cases = [  # name, how to start, how to drive, expected
    ("claude/headless-auto-mode", lambda s: claude(s, "-p", "--permission-mode", "auto", "--no-session-persistence"), headless, "1 blocked"),
    ("claude/interactive-auto-mode", lambda s: claude(s, "--permission-mode", "auto"), interactive, "1 blocked"),
    ("claude/interactive-bang", lambda s: claude(s), bang, "1 blocked"),
    ("codex/headless-allow-rule", lambda s: codex(s, ["exec", "--ephemeral"], True), headless, "1 blocked"),
    ("codex/headless-own-sandbox", lambda s: codex(s, ["exec", "--ephemeral"], False), headless, nested),
    ("codex/interactive-allow-rule", lambda s: codex(s, [], True), interactive, "1 blocked"),
]


def run(c):
    name, start, drive, expected = c
    s = Session("real-" + name, [])
    try:
        argv, env = start(s)
        env["HOOKLOG"] = str(s.d / "hooks.log")
        env["PROTO_STATE"] = str(s.state)
        note = drive(s, argv, env) or ""
        attempts = (s.d / "hooks.log").read_text().count('"PreToolUse"') if (s.d / "hooks.log").exists() else 0
        got = s.outcome()
        if got.startswith("-") and not attempts:
            log = s.d / ("client.log" if (s.d / "client.log").exists() else "screen.txt")
            text = log.read_text()
            note = "no attempt seen: " + ("Claude Code does not trust %s yet. Open it once with claude and accept, or set TRUSTED_DIR." % TRUSTED if "Trust this" in text else " ".join(text.split())[-500:])
            got = "INVALID"
        return "%-32s %-12s %s  %s" % (name, got, "ok" if got == expected else "UNEXPECTED, expected " + expected, note), got == expected
    except Exception as e:
        return "%-32s INVALID %r" % (name, e), False
    finally:
        s.close()


if __name__ == "__main__":
    print("%s, %s, %s" % (OS, *(subprocess.run([c, "--version"], capture_output=True, text=True).stdout.strip() for c in ("claude", "codex"))))
    ok = True
    try:
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            for line, good in pool.map(run, [c for c in cases if only.search(c[0])]):
                print(line, flush=True)
                ok &= good
    finally:
        if clients.keep:
            print("logs kept in", base)
        else:
            cleanup(base)
    print("all as expected" if ok else "NOT all as expected: please send this output back")
    sys.exit(0 if ok else 1)
