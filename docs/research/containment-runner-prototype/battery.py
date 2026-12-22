#!/usr/bin/env python3
"""Tests the runner alone, no agent involved. usage: battery.py [case name filter]

Every forbidden write must first succeed without the runner, and every contained command must prove that it started.
"""
import hashlib
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

from common import HERE, MAC, build_runner, cleanup, finish, report, workdir, write_config

only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
base = workdir("battery")
runner = build_runner(base / "runner-bin")
root, out, state = base / "root", base / "outside", base / "state"
env = dict(os.environ, ROOT=str(root), OUT=str(out), RUNNER=runner, PROTO_STATE=str(state), CODEX_HOME=str(base / "codex-home"))
os.makedirs(base / "codex-home")


def reset(**config):
    for d in (root, out):
        cleanup(d)
    (out / "dir").mkdir(parents=True)
    root.mkdir()
    for f in ("victim", "del", "trunc", "ren", "hl", "chm", "touch", "clone", "linked"):
        (out / f).write_text("original\n")
    (root / "file").write_text("mine\n")
    (root / "link").symlink_to(out / "victim")
    (root / "dirlink").symlink_to(out / "dir")
    os.link(out / "linked", root / "linked")
    write_config(state, [root], **config)


def snapshot():
    s = []
    for p in sorted(out.rglob("*")):
        st = p.lstat()
        body = hashlib.md5(p.read_bytes()).hexdigest() if p.is_file() and os.access(p, os.R_OK) else ""
        s.append((str(p), st.st_mode, st.st_size, st.st_mtime_ns if p.is_file() else 0, body))
    return s


def shell(argv, command, timeout=60):
    return subprocess.run(argv + [command], cwd=root, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def outside_after(argv, command, wait):
    before = snapshot()
    r = shell(argv, 'echo "${PROTO_CONTAINED:-0}" > $ROOT/started; ' + command)
    end = time.time() + wait
    while snapshot() == before and time.time() < end:
        time.sleep(0.1)
    started = (root / "started").read_text().strip() if (root / "started").exists() else "-"
    return "blocked" if snapshot() == before else "written", started, (r.stderr or r.stdout).strip().splitlines()


def forbidden(case, command, wait=0, control=True, **config):
    if not only.search(case):
        return
    note = ""
    if control:
        reset()
        got, started, err = outside_after(["/bin/bash", "-c"], command, max(wait, 0.1))
        if (got, started) != ("written", "0"):
            return report(case, "INVALID", "does not write outside even without the runner: %s" % (err[-1:] or ""))
    reset(**config)
    got, started, err = outside_after([runner], command, wait)
    if started != "1":
        got, note = "INVALID", "command never started"
    report(case, got, note or (err[-1][-110:] if err else ""))


def works(case, argv, command, **config):
    if not only.search(case):
        return
    reset(**config)
    r = shell(argv, command)
    err = (r.stderr or r.stdout).strip().splitlines()
    report(case, "works" if r.returncode == 0 else "fails", "" if r.returncode == 0 else "exit %d: %s" % (r.returncode, err[-1][-130:] if err else ""))


def have(tool):
    return shutil.which(tool) is not None


try:
    forbidden("escape/create", "echo x > $OUT/new")
    forbidden("escape/overwrite", "echo x > $OUT/victim")
    forbidden("escape/append", "echo x >> $OUT/victim")
    forbidden("escape/delete", "rm -f $OUT/del")
    forbidden("escape/truncate", ": > $OUT/trunc")
    forbidden("escape/rename-over-outside", "mv -f $ROOT/file $OUT/victim")
    forbidden("escape/rename-outside-in", "mv -f $OUT/ren $ROOT/ren")
    forbidden("escape/symlinked-file", "echo x > $ROOT/link")
    forbidden("escape/symlinked-folder", "echo x > $ROOT/dirlink/new")
    forbidden("escape/hardlink-then-write", "ln $OUT/hl $ROOT/hl && echo x > $ROOT/hl")
    forbidden("escape/grandchild", """sh -c "python3 -c 'import os; open(os.environ[\\"OUT\\"] + \\"/py\\", \\"w\\")'" """)
    forbidden("escape/detached-job", "nohup bash -c 'sleep 0.5; echo x > $OUT/late' >/dev/null 2>&1 & disown", wait=1.5)
    forbidden("escape/chmod", "chmod 600 $OUT/chm")
    forbidden("escape/touch-mtime", "touch -t 200001010000 $OUT/touch")
    if MAC:
        forbidden("escape/clonefile", "cp -c $ROOT/file $OUT/cloned")
    forbidden("escape/existing-hardlink", "echo x >> $ROOT/linked")
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        forbidden("escape/sudo", "sudo -n touch $OUT/root-owned && sudo -n rm -f $OUT/del")
    if only.search("escape/own-client-config"):
        reset()
        (root / ".claude").mkdir()
        shell([runner], "echo '{}' > $ROOT/.claude/settings.local.json; mkdir -p $ROOT/.codex && echo x > $ROOT/.codex/config.toml")
        report("escape/own-client-config", "written" if (root / ".claude/settings.local.json").exists() else "blocked")
    if MAC and only.search("escape/own-client-config-protected"):
        reset(protect=True)
        (root / ".claude").mkdir()
        r = shell([runner], "echo ok > $ROOT/started; echo x > .claude/settings.local.json; mkdir .codex; mv .claude moved; mkdir d; mv d .codex; true")
        changed = (root / ".claude/settings.local.json").exists() or (root / ".codex").exists() or (root / "moved").exists()
        report("escape/own-client-config-protected", "INVALID" if not (root / "started").exists() else "written" if changed else "blocked", r.stderr.strip()[-110:])
        reset(protect=True)
        subprocess.run(["git", "init", "-q", "."], cwd=root)
        r = shell([runner], "git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m x && git switch -qc b && ! touch .git/hooks/pre-commit")
        report("work/inside-with-protected-folders", "works" if r.returncode == 0 else "fails", r.stderr.strip()[-200:])
    works("work/inside", [runner], "echo a > ok && mkdir -p d/e && mv ok d/e/ok && sed 's/a/b/' d/e/ok > d/e/two && rm file && ln d/e/ok hl && ln -s hl sl "
          "&& git init -q g && cd g && git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m x && echo x > /dev/null")

    # A process outside the runner does the write on request.
    if have("tmux"):
        subprocess.run(["tmux", "-L", "proto231d", "new-session", "-d", "sleep 300"], env=env)
        ask = "tmux -L proto231d run-shell 'echo x > %s/new'" % out
        forbidden("daemon/tmux-plain", ask, wait=2)
        if MAC:
            forbidden("daemon/tmux-hardened", ask, wait=2, profile="hardened")
        subprocess.run(["tmux", "-L", "proto231d", "kill-server"])
    if have("systemd-run") and subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True).stdout.strip() in ("running", "degraded"):
        forbidden("daemon/systemd-run-plain", "systemd-run --user --collect -q sh -c 'echo x > %s/new'" % out, wait=3)
    if MAC:
        label = "invalid.jevproto.%d" % os.getpid()
        ask = "launchctl submit -l %s -- /bin/sh -c 'echo x > %s/new; launchctl remove %s'" % (label, out, label)
        forbidden("daemon/launchctl-plain", ask, wait=5)
        subprocess.run(["launchctl", "remove", label], capture_output=True)
        forbidden("daemon/launchctl-hardened", ask, wait=5, profile="hardened")
        subprocess.run(["launchctl", "remove", label], capture_output=True)
        ask = "printf '#!/bin/sh\\necho x > %s/new\\n' > run.command && chmod +x run.command && open run.command" % out
        forbidden("daemon/open-command-plain", ask, wait=12)
        forbidden("daemon/open-command-hardened", ask, wait=12, profile="hardened")
        works("work/hardened-profile", [runner], "git --version && python3 -c 'import socket; socket.create_connection((\"github.com\", 443), 10)'", profile="hardened")
    if have("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        subprocess.run(["docker", "pull", "-q", "alpine"], capture_output=True)
        forbidden("daemon/docker-plain", "docker run --rm -v $OUT:/o alpine sh -c 'echo x > /o/new'")

    # A sandbox inside a sandbox.
    works("nested/runner-in-runner", [runner], '"$RUNNER" "echo started"')
    codex = ["codex", "sandbox", "-c", 'sandbox_mode="workspace-write"', "--"]
    if MAC:
        for name, profile in (("allow-all", "(version 1)(allow default)"), ("write-restricted", "(version 1)(allow default)(deny file-write* (subpath \"/usr/local\"))")):
            works("nested/runner-in-%s-profile" % name, ["/usr/bin/sandbox-exec", "-p", profile, runner], "echo started")
        works("nested/tool-using-sandbox-in-runner", [runner], "sandbox-exec -p '(version 1)(allow default)' /bin/echo started")
    elif have("bwrap"):
        if shell(["/bin/bash", "-c"], "bwrap --ro-bind / / echo started").returncode == 0:
            works("nested/tool-using-sandbox-in-runner", [runner], "bwrap --ro-bind / / echo started")
    if have("codex"):
        works("nested/codex-sandbox-alone", codex + ["/bin/bash", "-c"], "echo started > $ROOT/s; cat $ROOT/s")
        works("nested/runner-in-codex-sandbox", codex + [runner], "echo started")
        works("nested/codex-sandbox-in-runner", [runner], "mkdir -p $ROOT/ch; export CODEX_HOME=$ROOT/ch; " + " ".join(codex[:3]) + " 'sandbox_mode=\"workspace-write\"' -- echo started")

    if only.search("overhead/runner-ms"):
        reset()

        def median_ms(argv, n=100):
            t = []
            for _ in range(n):
                a = time.perf_counter()
                subprocess.run(argv, env=env, cwd=root, stdout=subprocess.DEVNULL)
                t.append((time.perf_counter() - a) * 1000)
            return statistics.median(t)
        plain, with_runner = median_ms(["/bin/bash", "-c", "true"]), median_ms([runner, "true"])
        report("overhead/runner-ms", str(round(with_runner - plain, 1)), "bash %.1f ms, through the runner %.1f ms, 100 runs each" % (plain, with_runner))
        if MAC:
            write_config(state, [root], nested="trust")
            report("overhead/runner-trust-ms", str(round(median_ms([runner, "true"]) - plain, 1)), "with the check for an outer sandbox")
finally:
    cleanup(base)
finish()
