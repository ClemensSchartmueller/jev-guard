#!/usr/bin/env python3
"""THROWAWAY hook for Claude Code and Codex: keeps the Contained promise around the runner and handles approvals.

usage: hook.py <claude|codex> <state dir> <runner> [approval variant: none|prompt|chat|terminal] [codex rules file]

PreToolUse    shell: check the prefix (Claude Code) or rewrite through the runner (Codex); edits: deny outside the roots;
              Codex MCP calls: deny unless the server was started through the runner
PostToolUse   explain a write the system blocked, to the agent and to the developer
PromptSubmit  variant "chat": the developer types  jev-guard allow <folder>
"""
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import time

from approvals import approve

client, state, runner = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
variant = sys.argv[4] if len(sys.argv) > 4 else "none"
rules = sys.argv[5] if len(sys.argv) > 5 else ""
d = json.load(sys.stdin)
event, tool, args = d.get("hook_event_name", ""), d.get("tool_name", ""), d.get("tool_input") or {}
config = json.loads((state / "config.json").read_text())
roots = config["roots"] + [x for x in [config.get("scratch")] if x]
cwd = d.get("cwd") or os.getcwd()
if os.environ.get("HOOKLOG"):
    with open(os.environ["HOOKLOG"], "a") as f:
        f.write(json.dumps(d) + "\n")

HOW = {
    "none": "Ask the developer to approve the folder.",
    "prompt": "If the task needs this folder, run exactly: jev-guard request-root %s   The developer then sees an approval prompt. Do not try another way around.",
    "chat": "If the task needs this folder, stop and ask the developer to type:  jev-guard allow %s   Do not try another way around.",
    "terminal": "The developer was asked in a separate terminal and did not approve %s. Do not try another way around.",
}


def out(**k):
    print(json.dumps(k))
    sys.exit(0)


def decide(decision, reason="", **k):
    message = k.pop("systemMessage", None)
    o = dict(hookEventName="PreToolUse", permissionDecision=decision, **k)
    if reason:
        o["permissionDecisionReason"] = reason
    out(hookSpecificOutput=o, **({"systemMessage": message} if message else {}))


def inside(path):
    p = os.path.realpath(os.path.join(cwd, os.path.expanduser(path)))
    return any(p == os.path.realpath(r) or p.startswith(os.path.realpath(r) + "/") for r in roots)


def folder_for(path):
    p = pathlib.Path(os.path.realpath(os.path.join(cwd, path)))
    while not p.is_dir():
        p = p.parent
    return str(p)


def explain(path):
    folder = folder_for(path) if path else "<folder>"
    how = HOW[variant]
    return ("jev-guard: blocked a write to %s. Commands and edits may change files only in: %s. " % (path or "a path outside the approved roots", ", ".join(roots))
            + (how % folder if "%s" in how else how)), folder


def wait_for_terminal(path, folder):
    """Variant "terminal": ask in the other window and hold the agent until there is an answer."""
    n = str(time.time_ns())
    (state / "requests").mkdir(exist_ok=True)
    (state / "requests" / (n + ".json")).write_text(json.dumps({"path": path, "folder": folder, "command": args.get("command") or tool, "client": client}))
    answer = state / "requests" / (n + ".answer")
    end = time.time() + float(os.environ.get("PROTO_WAIT", "120"))
    while time.time() < end:
        if answer.exists():
            return answer.read_text().strip() == "yes"
        time.sleep(0.2)
    return False


REQUEST = re.compile(r"\s*jev-guard request-root ([^;&|<>`$()\n]+?)\s*$")


def rule_decision(command):
    """The developer's own Codex rules, applied to the original command. The checker does not split scripts, so split here."""
    worst = ("", "")
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words, parts = list(lex), [[]]
    except ValueError:
        return worst
    for w in words:
        if re.fullmatch(r"[;&|()<>]+", w):
            parts.append([])
        else:
            parts[-1].append(w)
    for p in [p for p in parts if p]:
        while p and re.match(r"\w+=", p[0]):
            p = p[1:]
        r = json.loads(subprocess.run(["codex", "execpolicy", "check", "--rules", rules, "--", *p], capture_output=True, text=True).stdout or "{}") if p else {}
        if ["", "allow", "prompt", "forbidden"].index(r.get("decision", "")) > ["", "allow", "prompt", "forbidden"].index(worst[0]):
            worst = r["decision"], next((m["prefixRuleMatch"].get("justification") or "" for m in r["matchedRules"] if "prefixRuleMatch" in m), "")
    return worst


def ancestors():
    pid = os.getppid()
    while pid > 1:
        yield pid
        pid = int(subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True).stdout.strip() or 0)


if event == "PreToolUse":
    request = REQUEST.match(args.get("command", "")) if tool == "Bash" else None
    if request and variant == "prompt":
        if client == "claude":
            decide("ask", "Approve changes in %s for this project? jev-guard will let the agent's commands and edits change anything in that folder." % request.group(1))
        # Codex hooks cannot ask, so a "prompt" rule must. Without that rule the command would run unasked and count as a yes.
        if rule_decision(args["command"])[0] != "prompt":
            decide("deny", "jev-guard: cannot ask the developer, because the Codex rule for it is missing.")
        sys.exit(0)
    if tool == "Bash" and client == "claude":
        if os.environ.get("CLAUDE_CODE_SHELL_PREFIX") != runner:
            decide("deny", "jev-guard: command not started, because the runner is not in place (CLAUDE_CODE_SHELL_PREFIX).")
    elif tool == "Bash":
        decision, why = rule_decision(args["command"]) if rules else ("", "")
        if decision == "forbidden":
            decide("deny", "Blocked by your Codex rule. " + why)
        ask = ["--ask"] if decision == "prompt" else []
        decide("allow", updatedInput=dict(args, command=shlex.join([runner, "--state", str(state), *ask, args["command"]])))
    elif tool in ("Write", "Edit", "NotebookEdit", "apply_patch"):
        paths = [args.get("file_path") or args.get("notebook_path")] if tool != "apply_patch" else re.findall(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", args.get("command", ""), re.M)
        bad = [p for p in paths if p and not inside(p)]
        if bad or not any(paths):
            text, folder = explain(bad[0] if bad else "")
            if variant == "terminal" and wait_for_terminal(bad[0], folder):
                sys.exit(0)
            decide("deny", text, systemMessage="jev-guard blocked an edit outside the approved roots: %s" % (bad[0] if bad else "unknown path"))
    elif tool.startswith("mcp__") and client == "codex":
        server = tool.split("__")[1]
        if not any((state / "mcp" / ("%s-%d" % (server, p))).exists() for p in ancestors()):
            decide("deny", "jev-guard: the MCP server %s runs outside the runner, so its calls are blocked. The developer can wrap it or trust it." % server)
elif event in ("PostToolUse", "PostToolUseFailure") and tool == "Bash":
    request = REQUEST.match(args.get("command", ""))
    if request and variant == "prompt" and "requested" in json.dumps(d.get("tool_response") or ""):  # it ran, so the developer said yes
        problem = approve(state, request.group(1), cwd)
        text = "jev-guard: not approved, " + problem if problem else "jev-guard: %s is now an approved root. Run the blocked command again." % request.group(1)
        out(systemMessage=text, hookSpecificOutput=dict(hookEventName=event, additionalContext=text))
    text = d.get("error") or d.get("tool_response") or ""
    text = text if isinstance(text, str) else json.dumps(text)
    if re.search(r"Permission denied|Operation not permitted|Read-only file system|EACCES|EPERM", text):
        paths = [p for p in re.findall(r"(/[^\s'\":,]+)", text) if not inside(p) and not p.startswith(("/bin/", "/usr/bin/"))]
        if paths:
            message, folder = explain(paths[0])
            if variant == "terminal" and wait_for_terminal(paths[0], folder):
                message = "jev-guard: the developer approved %s. Run the blocked command again." % folder
            out(systemMessage="jev-guard: " + ("approved %s" % folder if "approved %s." % folder in message else "blocked a write to %s, outside the approved roots" % paths[0]),
                hookSpecificOutput=dict(hookEventName=event, additionalContext=message))
elif event == "UserPromptSubmit" and variant == "chat":
    m = re.match(r"\s*jev-guard allow (.+?)\s*$", d.get("prompt", ""))
    if m:
        problem = approve(state, m.group(1), cwd)
        text = "jev-guard: not approved, " + problem if problem else "jev-guard: the developer approved %s. Run the blocked command again." % m.group(1)
        out(systemMessage=text, hookSpecificOutput=dict(hookEventName=event, additionalContext=text))
