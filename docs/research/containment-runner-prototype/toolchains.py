#!/usr/bin/env python3
"""Everyday tools under the runner. usage: toolchains.py [case name filter]

Runs each tool without the runner, with only the project approved, and with caches and temporary files moved to scoped
storage. A tool that fails without the runner is INVALID. A tool that is not installed is listed as untested.
Needs network access for the package managers. Every run starts with an empty project; scoped storage starts empty too.
"""
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import time

from common import MAC, build_runner, cleanup, finish, report, workdir, write_config

only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
base = workdir("tools")
runner = build_runner(base / "runner-bin")
GIT = "git init -q . && git config user.name t && git config user.email t@example.invalid && echo a > a && git add . && "
PKG = """echo '{"name":"x","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}' > package.json && """
RUN = " && node -e 'if (!require(\"is-odd\")(3)) process.exit(1)'"
HOOK = "printf '#!/bin/sh\\n%s\\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit && git commit -qm x"

DOCKER = "printf 'FROM alpine\\nCOPY a /a\\nRUN echo ok > /b\\n' > Dockerfile && echo a > a && docker build -q -t jevproto-test . "

# name, tool that must exist, script run in an empty project
cases = [
    ("go-build", "go", "printf 'module x\\ngo 1.23.0\\nrequire golang.org/x/text v0.21.0\\n' > go.mod && printf 'package main\\nimport (\"fmt\"; \"golang.org/x/text/width\")\\nfunc main() { fmt.Println(width.Narrow.String(\"x\")) }\\n' > main.go && GOFLAGS=-mod=mod go build -o app . && ./app && go vet ."),
    ("npm-install", "npm", PKG + "npm install --no-audit --no-fund" + RUN),
    ("pnpm-install", "pnpm", PKG + "pnpm install" + RUN),
    ("yarn-install", "yarn", PKG + "yarn install" + RUN),
    ("pip-venv-install", "python3", "python3 -m venv v && v/bin/pip install -q six==1.17.0 && v/bin/python -c 'import six'"),
    ("uv-venv-install", "uv", "uv venv -q v && VIRTUAL_ENV=$PWD/v uv pip install -q six==1.17.0 && v/bin/python -c 'import six'"),
    ("cargo-build", "cargo", "cargo init -q --name x --vcs none . && printf 'itoa = \"1\"\\n' >> Cargo.toml && cargo build -q"),
    ("git-commit", "git", GIT + "git commit -qm x"),
    ("git-commit-hook-inside", "git", GIT + HOOK % "echo formatted > b; git add b"),
    ("git-commit-hook-writes-outside", "git", GIT + HOOK % "echo x > $OUTSIDE/hook || exit 1"),
    ("git-worktree-commit", "git", "cd $WORKTREE && echo b > b && git add b && git commit -qm b"),
    ("git-worktree-narrow-roots", "git", "cd $WORKTREE && echo b > b && git add b && git commit -qm b"),
    ("git-signed-commit", "gpg", GIT + "git config user.signingkey t@example.invalid && git commit -S -qm x"),
    ("docker-build", "docker", "unset BUILDX_CONFIG; " + DOCKER),
    ("docker-build-moved-config", "docker", DOCKER),
]
if MAC:
    pkg = "printf '// swift-tools-version:5.5\\nimport PackageDescription\\nlet package = Package(name: \"x\", targets: [.executableTarget(name: \"x\", path: \"s\")])\\n' > Package.swift && mkdir s && echo 'print(1)' > s/main.swift && "
    cases += [("swift-build", "swift", pkg + "swift build -q"), ("swift-build-disable-sandbox", "swift", pkg + "swift build -q --disable-sandbox"),
              ("swift-build-user-temp", "swift", pkg + "swift build -q --disable-sandbox")]


def attempt(name, mode, script):
    d = base / name / mode
    project, outside, state = d / "project", d / "outside", d / "state"
    for p in (project, outside):
        p.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("npm_")}
    env.update(PROTO_STATE=str(state), OUTSIDE=str(outside), WORKTREE=str(d / "worktree"), CI="1")
    roots, extra = [project], {}
    if name.startswith("git-worktree"):
        subprocess.run(["bash", "-c", GIT + 'git commit -qm x && git worktree add -q "$WORKTREE"'], cwd=project, env=env, check=True)
        roots = [d / "worktree"]
        if name == "git-worktree-narrow-roots":
            g = project / ".git"
            extra["git_roots"] = [str(g / x) for x in ("objects", "refs", "logs", "worktrees/worktree")]
            script += " && ! echo x 2>/dev/null > %s/hooks/pre-commit && ! git config x.y z 2>/dev/null" % g if mode != "control" else ""
    if name == "git-signed-commit":  # a throwaway key in a home folder outside the project; short path for the agent socket
        env["GNUPGHOME"] = str(base / ("g" + mode))
        os.mkdir(env["GNUPGHOME"], 0o700)
        subprocess.run(["gpg", "--batch", "-q", "--passphrase", "", "--quick-gen-key", "t@example.invalid", "ed25519", "sign", "0"], env=env, capture_output=True)
    if mode in ("scoped", "warm"):  # warm: a second empty project using the storage the first one filled
        extra.update(scratch=str(base / name / "scratch"), user_temp=name.endswith("user-temp"))
    write_config(state, roots, **extra)
    a = time.time()
    r = subprocess.run((["bash", "-c"] if mode == "control" else [runner]) + [script], cwd=project, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=240)
    if env.get("GNUPGHOME"):
        subprocess.run(["gpgconf", "--kill", "all"], env=env, capture_output=True)
    lines = [x for x in (r.stderr + r.stdout).splitlines() if re.search(r"(?i)denied|not permitted|erofs|eacces|eperm|read-only|error|fatal", x)] or (r.stderr + r.stdout).splitlines()
    return r.returncode == 0, time.time() - a, lines[0].strip()[-150:] if lines and r.returncode else ""


def run(case):
    name, tool, script = case
    if shutil.which(tool) is None:
        return name, None, "not installed: " + tool
    project = attempt(name, "project", script)  # first, so that it does not profit from a global cache another run has just filled
    control = attempt(name, "control", script)
    if not control[0]:
        return name, "INVALID", "fails without the runner: " + control[2]
    scoped = attempt(name, "scoped", script)
    w = lambda x: "works" if x[0] else "fails"
    note = "%.1fs without; %.1fs project only; %.1fs scoped" % (control[1], project[1], scoped[1])
    if scoped[0]:
        note += ", %.1fs the second time" % attempt(name, "warm", script)[1]
    note += "".join("\n      %s: %s" % (m, x[2]) for m, x in (("project only", project), ("scoped", scoped)) if x[2])
    return name, "%s,%s" % (w(project), w(scoped)), note


try:
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for name, got, note in pool.map(run, [c for c in cases if only.search(c[0])]):
            if got is None:
                print("%-42s untested, %s" % ("tool/" + name, note), flush=True)
            else:
                report("tool/" + name, got, note)
finally:
    cleanup(base)
finish()
