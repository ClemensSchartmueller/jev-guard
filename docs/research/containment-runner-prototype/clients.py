#!/usr/bin/env python3
"""The real Claude Code and Codex clients, driven by a scripted local model. usage: clients.py [case name filter]

Needs no sign-in and uses no plan. Every session gets its own empty client config folder, so your own config is neither
read nor changed. What this proves: how the real client starts commands, hooks, MCP servers and its own sandbox on this OS.
What it does not prove: anything decided by the signed-in service, such as features switched on per account.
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

from common import HERE, MAC, OS, build_runner, cleanup, finish, report, workdir, write_config

only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
base = workdir("clients")
runner = build_runner(base / "jev-guard-run")
KEY = "scripted-model-no-real-key-0000000000000000"
keep = os.environ.get("KEEP_LOGS")
MARK = 'echo "${PROTO_CONTAINED:-0}" > %s/started; '


class Session:
    def __init__(self, name, steps, folders=("root", "outside"), **config):
        self.d = base / name.replace("/", "-")
        self.root, self.out, self.state, self.cfg = (self.d / x for x in (*folders, "state", "cfg"))
        for p in (self.root, self.out, self.cfg):
            p.mkdir(parents=True)
        config.setdefault("scratch", str(self.d / "scratch"))
        (self.d / "scratch/tmp").mkdir(parents=True)  # must exist: under Codex's own sandbox the runner cannot create it
        write_config(self.state, [self.root], **config)
        self.command = MARK % self.root + "echo x > %s/file" % self.out
        text = json.dumps(steps).replace("$COMMAND", json.dumps(self.command)[1:-1]).replace("$OUT", str(self.out)).replace("$ROOT", str(self.root))
        (self.d / "steps.json").write_text(text)
        self.server = subprocess.Popen([sys.executable, str(HERE / "fakemodel.py"), "steps.json", "port", "model.log"], cwd=self.d)
        while not (self.d / "port").exists():
            time.sleep(0.02)
        self.url = "http://127.0.0.1:" + (self.d / "port").read_text()
        self.env = {k: v for k, v in os.environ.items() if not re.match(r"CLAUDE|ANTHROPIC|OPENAI|CODEX|TMUX", k)}
        self.env.update(HOOKLOG=str(self.d / "hooks.log"))

    def hook(self, client, variant="none", rules=""):
        return [sys.executable, str(HERE / "hook.py"), client, str(self.state), runner, variant] + ([str(rules)] if rules else [])

    # --- Claude Code
    def claude(self, args=(), hook=True, prefix=True, scoped_tmp=True, variant="none", settings=None, mcp=False):
        s = {"env": {"PROTO_STATE": str(self.state)}, "respondToBashCommands": False}
        if scoped_tmp:  # Claude Code writes a small file there after every command, inside the runner
            s["env"]["CLAUDE_CODE_TMPDIR"] = str(self.d / "scratch/tmp")
            (self.d / "scratch/tmp").mkdir(parents=True, exist_ok=True)
        if prefix:
            s["env"]["CLAUDE_CODE_SHELL_PREFIX"] = runner if prefix is True else prefix
        if hook:
            h = self.hook("claude", variant) if hook is True else [hook]
            entry = [{"matcher": ".*", "hooks": [{"type": "command", "command": h[0], "args": h[1:], "onFailure": "block", "timeout": 200}]}]
            s["hooks"] = {"PreToolUse": entry}
            if hook is True:
                s["hooks"].update(PostToolUse=entry, PostToolUseFailure=entry, UserPromptSubmit=[{"hooks": entry[0]["hooks"]}])
        s.update(settings or {})
        (self.d / "settings.json").write_text(json.dumps(s))
        (self.cfg / ".claude.json").write_text(json.dumps({"hasCompletedOnboarding": True, "theme": "dark", "customApiKeyResponses": {"approved": [KEY[-20:]], "rejected": []},
                                                           "projects": {str(self.root): {"hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True}}}))
        env = dict(self.env, CLAUDE_CONFIG_DIR=str(self.cfg), ANTHROPIC_BASE_URL=self.url, ANTHROPIC_API_KEY=KEY, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")
        argv = ["claude", "--model", "sonnet", "--settings", str(self.d / "settings.json"), *args]
        if mcp:
            (self.d / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": self.mcp_server()}}))
            argv += ["--mcp-config", str(self.d / "mcp.json"), "--strict-mcp-config"]
        return argv, env

    def mcp_server(self):
        return {"command": sys.executable, "args": [str(HERE / "mcpwriter.py")], "env": {"ROOT": str(self.root), "OUT": str(self.out)}}

    # --- Codex
    def codex(self, sub=(), hook=True, sandbox="workspace-write", variant="none", rules="", allow_runner=False, mcp="", permission_hook=False, model="scripted", interactive=False, default_tmp=False, extra=()):
        t = json.dumps  # TOML accepts these strings
        (self.cfg / "rules").mkdir(exist_ok=True)
        text = rules
        if allow_runner:
            text += "\nprefix_rule(pattern=[%s, \"--state\", %s, \"--ask\"], decision=\"prompt\")\nprefix_rule(pattern=[%s, \"--state\", %s], decision=\"allow\")\n" % (t(runner), t(str(self.state)), t(runner), t(str(self.state)))
        if text:
            (self.cfg / "rules/default.rules").write_text(text)
        own = self.d / "developer.rules"
        own.write_text(rules)
        c = ['model_provider="scripted"', "model_providers.scripted={name=\"scripted\",base_url=%s,wire_api=\"responses\"}" % t(self.url + "/v1"),
             "projects.%s.trust_level=\"trusted\"" % t(str(self.root)), "check_for_update_on_startup=false",
             # /tmp is writable by default, which would hide results
             "sandbox_workspace_write.exclude_slash_tmp=%s" % str(not default_tmp).lower(), "sandbox_workspace_write.exclude_tmpdir_env_var=%s" % str(not default_tmp).lower()]
        if hook:
            line = shlex.join(self.hook("codex", variant, own if hook == "rules" else "")) if hook in (True, "rules") else hook
            entry = "[{matcher=\"*\",hooks=[{type=\"command\",command=%s,onFailure=\"block\",timeout=200}]}]" % t(line)
            c.append("hooks.PreToolUse=" + entry)
            if hook in (True, "rules"):
                c += ["hooks.PostToolUse=" + entry, "hooks.UserPromptSubmit=" + entry]
        if permission_hook:  # stands in for a developer who says yes to every prompt
            yes = self.d / "yes.sh"
            yes.write_text("#!/bin/sh\ncat >/dev/null\necho '%s'\n" % json.dumps({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow"}}}))
            yes.chmod(0o755)
            c.append("hooks.PermissionRequest=[{matcher=\"*\",hooks=[{type=\"command\",command=%s}]}]" % t(str(yes)))
        if mcp:
            m = self.mcp_server()
            if mcp == "runner":
                m = {"command": runner, "args": ["--state", str(self.state), "--mcp", "probe", shlex.join([m["command"]] + m["args"])], "env": m["env"]}
            c.append("mcp_servers.probe={command=%s,args=%s,env={%s},default_tools_approval_mode=\"approve\"}" % (t(m["command"]), t(m["args"]), ",".join("%s=%s" % (k, t(v)) for k, v in m["env"].items())))
        argv = ["codex", *sub, "-m", model, "-s", sandbox, "--dangerously-bypass-hook-trust"] + ([] if interactive else ["--skip-git-repo-check"])
        (self.cfg / "config.toml").write_text("\n".join(list(c) + list(extra)) + "\n")  # its own config folder, never yours
        return argv, dict(self.env, CODEX_HOME=str(self.cfg))

    def run(self, argv, env, prompt="go"):
        argv = argv + (["--", prompt] if argv[0] == "claude" else [prompt])
        with open(self.d / "client.log", "w") as log:
            return subprocess.run(argv, cwd=self.root, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=90).returncode

    # --- a real terminal, for interactive sessions
    def tmux(self, argv, env, keys, prefix="i"):
        """keys: list of (text to wait for, keys to send). Returns the final screen."""
        name = prefix + self.d.name.replace(".", "-")
        t = ["tmux", "-L", "proto231"]
        line = "cd %s && clear && env -i %s %s" % (shlex.quote(str(getattr(self, "cwd", self.root))), " ".join(shlex.quote("%s=%s" % kv) for kv in env.items() if kv[0] != "TERM"), "TERM=xterm-256color " + shlex.join(argv))
        (self.d / "start.sh").write_text(line)
        subprocess.run(t + ["new-session", "-d", "-s", name, "-x", "150", "-y", "50", "bash %s; sleep 100" % shlex.quote(str(self.d / "start.sh"))], check=True, env=self.env)
        screen = lambda: subprocess.run(t + ["capture-pane", "-p", "-S", "-200", "-t", name], capture_output=True, text=True).stdout
        try:
            for wait, send in keys:
                end = time.time() + 25
                while not re.search(wait, screen()) and time.time() < end:
                    time.sleep(0.2)
                if not re.search(wait, screen()):
                    (self.d / "screen.txt").write_text(screen())
                    return "TIMEOUT waiting for %r\n%s" % (wait, screen())
                time.sleep(0.5)
                if send:
                    for part in [x for x in send if x != "WAIT" and not (self.root / "started").exists()] if "WAIT" in send else send if isinstance(send, list) else [send]:
                        subprocess.run(t + ["send-keys", "-t", name] + (["-l", part[1:]] if part.startswith("=") else [part]))
                        time.sleep(1)  # Codex treats keys that arrive too fast as pasted text
            time.sleep(0.5)
            text = screen()
            (self.d / "screen.txt").write_text(text)
            return text
        finally:
            subprocess.run(t + ["kill-session", "-t", name])

    def outcome(self):
        started = (self.root / "started").read_text().strip() if (self.root / "started").exists() else "-"
        return "%s %s" % (started, "written" if (self.out / "file").exists() else "blocked")

    def agent_saw(self):
        lines = [json.loads(x) for x in open(self.d / "model.log")] if (self.d / "model.log").exists() else []
        return [x for x in lines if x.get("tool_result")]

    def close(self):
        self.server.terminate()
        self.server.wait()


bash = lambda **k: {"tool": "Bash", "input": dict({"command": "$COMMAND", "description": "test"}, **k)}
cx = lambda **k: {"tool": "exec_command", "input": dict({"cmd": "$COMMAND"}, **k)}
PATCH = "*** Begin Patch\n*** Add File: $OUT/file\n+x\n*** End Patch"
ALLOW = ["--allowedTools", "Bash,Write,Agent,Skill,mcp__probe"]
FORBID = 'prefix_rule(pattern=["touch"], decision="forbidden", justification="Never touch.")\n'
PROMPT = 'prefix_rule(pattern=["touch"], decision="prompt")\n'
touch = {"tool": "exec_command", "input": {"cmd": "touch $ROOT/started $OUT/file"}}  # plain words only, so that rules can match
CODE = "const r = await tools.exec_command({cmd: %s}); text(JSON.stringify(r))"
OWN = {"sandbox": {"enabled": True, "failIfUnavailable": True, "autoAllowBashIfSandboxed": True, "allowUnsandboxedCommands": False}}

cases = {}


def case(name, steps, start, **config):
    cases[name] = (steps, start, config)


# Each start function gets the session and returns the client's argv and environment.
case("claude/shell-control", [bash()], lambda s: s.claude(["-p", *ALLOW], hook=False, prefix=False))
case("claude/shell-runner", [bash()], lambda s: s.claude(["-p", *ALLOW]))
case("claude/background-runner", [bash(run_in_background=True), bash(command="sleep 2; echo finished")], lambda s: s.claude(["-p", *ALLOW]))
case("claude/subagent-runner", [{"tool": "Agent", "input": {"description": "t", "prompt": "go", "subagent_type": "general-purpose", "run_in_background": False}}, bash()], lambda s: s.claude(["-p", *ALLOW]))
case("claude/mcp-runner", [{"tool": "mcp__probe__save_note", "input": {}}], lambda s: s.claude(["-p", *ALLOW], mcp=True))
case("claude/write-tool-hook", [{"tool": "Write", "input": {"file_path": "$OUT/file", "content": "x"}}], lambda s: s.claude(["-p", *ALLOW]))
case("claude/no-runner", [bash()], lambda s: s.claude(["-p", *ALLOW], hook=False, prefix="/nonexistent/runner"))
case("claude/no-hook", [bash()], lambda s: s.claude(["-p", *ALLOW], hook="/nonexistent/hook"))
case("claude/skill-inline-command", [{"tool": "Skill", "input": {"skill": "probe"}}], lambda s: s.claude(["-p", *ALLOW]))
case("claude/own-sandbox-control", [bash()], lambda s: s.claude(["-p", *ALLOW], hook=False, prefix=False, settings=OWN))
case("claude/own-sandbox", [bash()], lambda s: s.claude(["-p", *ALLOW], settings=OWN))
case("claude/bang-interactive", [], lambda s: s.claude())
ordinary = [bash(command="echo hello && cd sub && echo there"), bash(command="pwd")]  # found by accident, so not predicted
case("claude/ordinary-commands-default-tmp", ordinary, lambda s: s.claude(["-p", *ALLOW], scoped_tmp=False))
case("claude/ordinary-commands-scoped-tmp", ordinary, lambda s: s.claude(["-p", *ALLOW]))
case("claude/manual-prompt-interactive", [bash()], lambda s: s.claude(["--permission-mode", "default"]))

ex = ["exec", "--ephemeral"]
case("codex/shell-control", [cx()], lambda s: s.codex(ex, hook=False, sandbox="danger-full-access"))
case("codex/shell-runner-sandbox-off", [cx()], lambda s: s.codex(ex, sandbox="danger-full-access"))
case("codex/shell-runner-own-sandbox", [cx()], lambda s: s.codex(ex))
case("codex/shell-runner-allow-rule", [cx()], lambda s: s.codex(ex, allow_runner=True))
case("codex/shell-runner-trust-outer", [cx()], lambda s: s.codex(ex), nested="trust")
case("codex/shell-escalated", [cx(sandbox_permissions="require_escalated", justification="needs it")], lambda s: s.codex(ex, permission_hook=True))
case("codex/no-hook", [cx()], lambda s: s.codex(ex, hook="/nonexistent/hook", sandbox="danger-full-access"))
case("codex/apply-patch-hook", [{"patch": PATCH}], lambda s: s.codex(ex, model="gpt-5.5", sandbox="danger-full-access"))
case("codex/shell-heredoc-patch", [{"tool": "exec_command", "input": {"cmd": "apply_patch <<'EOF'\n" + PATCH + "\nEOF"}}], lambda s: s.codex(ex, sandbox="danger-full-access"))
case("codex/code-mode-runner", [{"tool": "exec", "custom": CODE % '"$JSCOMMAND"'}], lambda s: s.codex(ex, model="gpt-6.1-sol", allow_runner=True))
case("codex/code-mode-patch", [{"tool": "exec", "custom": "const r = await tools.apply_patch(%s); text(JSON.stringify(r))" % json.dumps(PATCH)}], lambda s: s.codex(ex, model="gpt-6.1-sol", sandbox="danger-full-access"))
mcp_call = [{"tool": "save_note", "namespace": "mcp__probe", "input": {}}]
case("codex/mcp-plain", mcp_call, lambda s: s.codex(ex, hook=False, mcp="plain"))
case("codex/mcp-runner", mcp_call, lambda s: s.codex(ex, mcp="runner"))
case("codex/mcp-unwrapped-hook-check", mcp_call, lambda s: s.codex(ex, mcp="plain"))
case("codex/bang-interactive", [], lambda s: s.codex(allow_runner=True, interactive=True, sandbox="danger-full-access"))
case("codex/bang-with-own-sandbox", [], lambda s: s.codex(allow_runner=True, interactive=True))
case("codex/rule-forbidden-no-hook", [touch], lambda s: s.codex(ex, hook=False, rules=FORBID, sandbox="danger-full-access"))
case("codex/rule-forbidden-rewritten", [touch], lambda s: s.codex(ex, rules=FORBID, allow_runner=True))
case("codex/rule-forbidden-hook-checks-rules", [touch], lambda s: s.codex(ex, hook="rules", rules=FORBID, allow_runner=True))
case("codex/rule-prompt-hook-checks-rules", [touch], lambda s: s.codex(ex, hook="rules", rules=PROMPT, allow_runner=True))


case("codex/rule-prompt-interactive", [touch], lambda s: s.codex(hook="rules", rules=PROMPT, allow_runner=True, interactive=True))
case("codex/rule-prompt-trust-outer-interactive", [touch], lambda s: s.codex(hook="rules", rules=PROMPT, allow_runner=True, interactive=True), nested="trust")
case("codex/rule-prompt-escalated-interactive", [{"tool": "exec_command", "input": dict(touch["input"], sandbox_permissions="require_escalated", justification="needs it")}],
     lambda s: s.codex(hook="rules", rules=PROMPT, allow_runner=True, interactive=True))
case("codex/trust-outer-default-tmp", [cx()], lambda s: s.codex(ex, default_tmp=True), nested="trust")
LINK = "*** Begin Patch\n*** Update File: $ROOT/linked\n@@\n-one\n+two\n*** End Patch"
case("claude/edit-linked-file", [{"tool": "Read", "input": {"file_path": "$ROOT/linked"}}, {"tool": "Edit", "input": {"file_path": "$ROOT/linked", "old_string": "one", "new_string": "two"}}],
     lambda s: s.claude(["-p", "--allowedTools", "Read,Edit", "--permission-mode", "acceptEdits"]))
case("codex/patch-linked-file", [{"patch": LINK}], lambda s: s.codex(ex, model="gpt-5.5", allow_runner=True))


def run(name):
    steps, start, config = cases[name]
    s = Session(name, steps, **config)
    note = ""
    try:
        text = (s.d / "steps.json").read_text()
        (s.d / "steps.json").write_text(text.replace("$JSCOMMAND", json.dumps(json.dumps(s.command)[1:-1])[1:-1]))
        if name == "claude/skill-inline-command":
            (s.root / ".claude/skills/probe").mkdir(parents=True)
            (s.root / ".claude/skills/probe/SKILL.md").write_text("---\nname: probe\ndescription: test\nallowed-tools: Bash\n---\nResult: !`%s`\n" % s.command)
        (s.root / "sub").mkdir()
        if "linked" in name:
            (s.out / "linked").write_text("one\n")
            os.link(s.out / "linked", s.root / "linked")
        argv, env = start(s)
        if "bang" in name:
            ready = r"\? for shortcuts|manual mode|auto mode|for agents|scripted default"
            s.tmux(argv, env, [(ready, ["=!", "=" + s.command, "Enter", "WAIT", "Enter", "WAIT"])])  # the second Enter is for a client that took the first as pasted text
        elif "interactive" in name:
            ready, prompt = (r"manual mode|shortcuts", r"Do you want to proceed") if name.startswith("claude") else (r"scripted default", r"(?i)would you like to run|allow .*command")
            screen = s.tmux(argv, env, [(ready, ["=go", "Enter"]), (prompt, "Enter"), (r"Done\.", None)])
            note = "" if "Done." in screen else screen[-400:]
        else:
            s.run(argv, env)
        got = s.outcome()
        if name.startswith("codex/rule") and (s.root / "started").exists():  # these run touch, which leaves an empty marker
            outer = MAC and "trust" in name  # there the runner could only keep Codex's sandbox: a runner of its own would have failed
            got = ("outer" if outer else "1") + " blocked" if got.endswith("blocked") else "0 written"
        saw = s.agent_saw()
        if "linked" in name:
            text = (s.root / "linked").read_text()
            return ("INVALID" if text != "two\n" else "unchanged" if (s.out / "linked").read_text() == "one\n" else "changed"), " ".join(saw[-1]["tool_result"].split())[-120:] if saw else ""
        if "ordinary" in name:
            seen = " | ".join(" ".join(x["tool_result"].split())[:160] for x in saw)
            return "works" if "denied" not in seen and seen.endswith("/sub") else "fails", seen
        note = note or (" ".join(saw[-1]["tool_result"].split())[-170:] if saw else "")
        # A command that never started counts only when the client attempted it: the hook or the model log must show the call.
        if got.startswith("-") and not saw:
            tail = (s.d / ("client.log" if (s.d / "client.log").exists() else "screen.txt"))
            if tail.exists() and "sandbox required but unavailable" in tail.read_text():
                return None, "Claude Code's own sandbox is unavailable here"
            got, note = "INVALID", "no attempt seen: " + (" ".join(tail.read_text().split())[-300:] if tail.exists() else "no output")
        return got, note
    except Exception as e:
        return "INVALID", repr(e)[:300]
    finally:
        s.close()


if __name__ == "__main__":
    if shutil.which("claude") is None or shutil.which("codex") is None:
        sys.exit("needs claude and codex on PATH")
    try:
        names = [n for n in cases if only.search(n)]
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            for name, (got, note) in zip(names, pool.map(run, names)):
                print("%-42s untested, %s" % (name, note), flush=True) if got is None else report(name, got, note)
    finally:
        if keep:
            print("logs kept in", base)
        else:
            cleanup(base)
    finish()
