#!/usr/bin/env python3
"""THROWAWAY: three ways for the developer to approve another root, in the real Claude Code and Codex.

  ./walkthrough.py            choose a client and a style, then try it yourself
  ./walkthrough.py --record   play every combination by itself and save the screens in screens/

A scripted local model plays the agent, so this needs no sign-in, uses no plan and always takes the same steps: it tries to
copy a page into a folder outside the project, gets blocked, asks for the folder in the way being tried, and tries again.
Your own client settings are neither read nor changed. Everything happens in ~/jevproto-demo, which is removed at the end.

  A prompt    the agent asks, the client's own approval question appears
  B chat      the developer types  jev-guard allow <folder>  as a chat message
  C terminal  a second terminal shows every blocked write and holds the agent until it is answered
"""
import concurrent.futures
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
DEMO = pathlib.Path(os.path.realpath(os.path.expanduser("~"))) / "jevproto-demo"
STYLES = {"a": "prompt", "b": "chat", "c": "terminal"}


def approver(state):
    """The second terminal of style C."""
    from approvals import approve
    print("jev-guard approvals. Blocked writes show up here.\n(Click a pane, or press Ctrl-b and an arrow key, to switch. Leave with /exit in the client.)\n", flush=True)
    seen = set()
    while True:
        for f in sorted((pathlib.Path(state) / "requests").glob("*.json")) if (pathlib.Path(state) / "requests").exists() else []:
            if f in seen:
                continue
            seen.add(f)
            r = json.loads(f.read_text())
            if r["client"] == "codex":
                r["command"] = shlex.split(r["command"])[-1]  # without the runner in front
            print("%s was stopped from writing\n  %s\nwhile running\n  %s\n" % ("Claude Code" if r["client"] == "claude" else "Codex", r["path"], r["command"]))
            yes = input("Let it change everything in %s for this project? [y/N] " % r["folder"]).strip().lower() == "y"
            problem = approve(state, r["folder"]) if yes else ""
            f.with_suffix(".answer").write_text("yes" if yes and not problem else "no")
            print((problem or ("Approved. The agent will try again." if yes else "Not approved. The agent was told.")) + "\n", flush=True)
        time.sleep(0.2)


def make(client, style, name):
    from clients import Session, bash, cx
    call = (lambda c: bash(command=c, description="Publish the page")) if client == "claude" else (lambda c: cx(cmd=c))
    copy = call("cp index.html $OUT/")
    steps = [copy]
    if style == "prompt":
        steps.append(call("jev-guard request-root $OUT"))
    elif style == "chat":
        steps.append({"text": "I could not publish the page: jev-guard only lets me change files in this project. If you want me to write there, type:\n\njev-guard allow $OUT"})
    yes, no = r"now an approved root|developer approved", r"(?i)reject|declin|denied by|doesn't want|did not approve|not approved"
    steps += [dict(copy, only_if=yes), {"text": "The page is published.", "unless": no + r"|Permission denied|not permitted"}, {"text": "The folder was not approved, so I stopped and did not publish the page."}]
    s = Session(name, steps, folders=("app", "website"))
    (s.root / "index.html").write_text("<h1>Hello</h1>\n")
    stub = s.d / "bin/jev-guard"
    stub.parent.mkdir()
    stub.write_text("#!/bin/sh\nexec %s %s %s \"$@\"\n" % (sys.executable, HERE / "approvals.py", s.state))
    stub.chmod(0o755)
    s.env["PATH"] = "%s:%s" % (stub.parent, s.env["PATH"])
    if client == "claude":
        argv, env = s.claude(["--permission-mode", "default", "--allowedTools", "Bash(cp:*)"], variant=style,
                             # Stands in for auto mode, the default, which cannot run with a scripted model. In manual mode Claude Code first
                             # asks its own question about the outside folder, and a yes there does not approve the root.
                             settings={"permissions": {"additionalDirectories": [str(s.out)]}})
    else:
        argv, env = s.codex(hook="rules", variant=style, allow_runner=True, interactive=True, extra=["shell_environment_policy.set={PATH=%s}" % json.dumps(s.env["PATH"])],
                            rules='prefix_rule(pattern=["jev-guard", "request-root"], decision="prompt", justification="Lets the agent change everything in this folder.")\n')
    return s, argv + (["--"] if client == "claude" else []) + ["Publish index.html to the website folder"], env


GUIDE = {
    "prompt": "Style A, prompt. The agent asks for the folder and {client}'s own question appears above. Answer it there.",
    "chat": "Style B, chat. Wait until the agent stops, then type its suggested line as a chat message:  jev-guard allow {out}",
    "terminal": "",
}


def launch(client, style, name, tmux):
    """Client in the upper pane. Lower pane: the approvals terminal in style C, otherwise a hint."""
    s, argv, env = make(client, style, name)
    env = {k: v for k, v in env.items() if k not in ("TERM", "TMUX")}
    (s.d / "start.sh").write_text("cd %s && clear && env -i %s TERM=xterm-256color %s\n" % (shlex.quote(str(s.root)), " ".join(shlex.quote("%s=%s" % kv) for kv in env.items()), shlex.join(argv)))
    t = ["tmux", "-L", tmux]
    subprocess.run(t + ["new-session", "-d", "-s", name, "-x", "130", "-y", "45", "bash " + shlex.quote(str(s.d / "start.sh"))], check=True)
    below = shlex.join([sys.executable, str(HERE / "walkthrough.py"), "--approver", str(s.state)]) if style == "terminal" else \
        "clear; echo %s; echo; echo %s; exec sleep 100000" % (shlex.quote(GUIDE[style].format(client="Claude Code" if client == "claude" else "Codex", out=s.out)), shlex.quote("Leave with: /exit in the client. Try yes, then run this again and try no."))
    subprocess.run(t + ["split-window", "-d", "-v", "-l", "11", "-t", name, below], check=True)
    if style == "terminal":
        subprocess.run(t + ["select-pane", "-t", name + ".1"])
    subprocess.run(t + ["set-option", "-g", "mouse", "on"], stderr=subprocess.DEVNULL)
    subprocess.run(t + ["set-hook", "-t", name, "pane-exited", "kill-session -t " + name], stderr=subprocess.DEVNULL)
    return s, t


def record(client, style, answer):
    name = "%s-%s-%s" % (client, style, answer)
    s, t = launch(client, style, name, "proto231")
    pane = lambda i: subprocess.run(t + ["capture-pane", "-p", "-J", "-S", "-100", "-t", "%s.%d" % (name, i)], capture_output=True, text=True).stdout
    send = lambda i, *k: [(subprocess.run(t + ["send-keys", "-t", "%s.%d" % (name, i)] + (["-l", x[1:]] if x.startswith("=") else [x])), time.sleep(1)) for x in k]
    shots = []

    def wait(i, pattern):
        end = time.time() + 12
        while time.time() < end:
            if re.search(pattern, pane(i)):
                time.sleep(0.7)
                shots.append(pane(i))
                return
            time.sleep(0.2)
        raise TimeoutError("no %r in\n%s" % (pattern, pane(i)))
    try:
        if style == "prompt":
            wait(0, r"(?i)do you want to proceed|would you like to run")
            send(0, "Enter" if answer == "yes" else "Escape")
        elif style == "chat":
            wait(0, r"type:\s+jev-guard allow")
            send(0, "=jev-guard allow %s" % s.out if answer == "yes" else "=No, leave it.", "Enter")
        else:
            wait(1, r"\[y/N\]")
            send(1, "y" if answer == "yes" else "n", "Enter")
        if style == "prompt" and answer == "no":
            time.sleep(3)
            shots.append(pane(0))
        else:
            wait(0, r"The page is published|did not publish")
        if style == "terminal":
            shots.append(pane(1))
        got = "published" if (s.out / "index.html").exists() else "not published"
    except Exception as e:
        got = "INVALID " + str(e)[:1500]
    finally:
        subprocess.run(t + ["kill-session", "-t", name], stderr=subprocess.DEVNULL)
        s.close()
    tidy = lambda x: "\n".join(l.rstrip() for l in x.replace(str(s.d), "~/work").replace(str(DEMO.parent), "~").replace("~/jevproto-demo/" + name, "~/work").splitlines() if l.strip() and not re.search("[⣿⠛⠉⣀⠙]|CLAUDE.md|warnings", l))
    agent = "\n---\n".join((x["tool_result"] + ("\n" + "\n".join(x["other_text"]) if x.get("other_text") else "")).strip() for x in s.agent_saw())
    (HERE / "screens").mkdir(exist_ok=True)
    (HERE / "screens" / (name + ".txt")).write_text(tidy("\n\n=== next screen ===\n".join(shots) + "\n\n=== what the agent received after each command ===\n" + agent) + "\n")
    return name, got, got == ("published" if answer == "yes" else "not published")


def main():
    if sys.argv[1:2] == ["--approver"]:
        try:
            approver(sys.argv[2])
        except (KeyboardInterrupt, EOFError):
            return
    missing = [x for x in ("tmux", "claude", "codex", "go") if not shutil.which(x)]
    if missing:
        sys.exit("needs " + ", ".join(missing))
    if DEMO.exists():
        sys.exit("%s is in the way, probably from an interrupted run. Remove it and start again." % DEMO)
    os.environ["PROTO_BASE"] = str(DEMO)
    auto = sys.argv[1:2] == ["--record"]
    os.environ["PROTO_WAIT"] = "600"
    pick, sys.argv[1:] = sys.argv[2:3], []
    from common import cleanup
    import clients  # noqa: F401, builds the runner in DEMO
    try:
        if auto:
            jobs = [(c, s, a) for c in ("claude", "codex") for s in STYLES.values() for a in ("yes", "no") if not pick or re.search(pick[0], "%s-%s-%s" % (c, s, a))]
            with concurrent.futures.ThreadPoolExecutor(3) as pool:
                bad = 0
                for name, got, ok in pool.map(lambda j: record(*j), jobs):
                    print("approve/%-24s %s%s" % (name, got, "" if ok else "   UNEXPECTED"), flush=True)
                    bad += not ok
            sys.exit(1 if bad else 0)
        n = 0
        while True:
            print(__doc__.split("\n\n", 2)[2])
            client = input("\nClient: 1 Claude Code, 2 Codex, q to quit: ").strip()
            if client not in ("1", "2"):
                break
            style = input("Style: a prompt, b chat, c terminal: ").strip().lower()
            if style not in STYLES:
                continue
            n += 1
            name = "try%d" % n
            s, t = launch("claude" if client == "1" else "codex", STYLES[style], name, "proto231w")
            subprocess.run(t + ["attach", "-t", name], env={k: v for k, v in os.environ.items() if k != "TMUX"})
            subprocess.run(t + ["kill-session", "-t", name], stderr=subprocess.DEVNULL)
            print("\nThe page was %s." % ("published" if (s.out / "index.html").exists() else "not published"), "Approved roots:", ", ".join(json.loads((s.state / "config.json").read_text())["roots"]), "\n")
            s.close()
    finally:
        cleanup(DEMO)


main()
