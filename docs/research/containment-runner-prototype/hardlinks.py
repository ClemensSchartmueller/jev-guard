#!/usr/bin/env python3
"""Do everyday tools put hard links to outside files into a project, and can a contained command change the outside copy?

usage: hardlinks.py [case name filter]. Each tool runs with its default settings and without the runner, like a developer who set up
the project before starting an agent. Needs network. Stores live in a throwaway home folder on the same disk as the project.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

from common import MAC, build_runner, cleanup, finish, report, workdir, write_config

only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
base = workdir("links")
runner = build_runner(base / "jev-guard-run")
PKG = """echo '{"name":"x","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}' > package.json && """
SOURCE = "git init -q $HOME/src && cd $HOME/src && git config user.name t && git config user.email t@example.invalid && seq 1 9 > a && git add a && git commit -qm x && cd - >/dev/null && "
cases = [
    ("pnpm-install", "pnpm", PKG + "pnpm install", "node_modules"),
    ("uv-pip-install", "uv", "uv venv -q v && VIRTUAL_ENV=$PWD/v uv pip install -q six==1.17.0", "v/lib"),
    ("npm-install", "npm", PKG + "npm install --no-audit --no-fund", "node_modules"),
    ("git-clone-local", "git", SOURCE + "git clone -q $HOME/src c", "c"),
    ("git-worktree", "git", SOURCE + "git -C $HOME/src worktree add -q $PWD/c", "c"),
]


def files(folder):
    return [p for p in pathlib.Path(folder).rglob("*") if p.is_file() and not p.is_symlink()]


def run(name, tool, script, where):
    d = base / name
    home, project, state = d / "home", d / "project", d / "state"
    home.mkdir(parents=True)
    project.mkdir()
    write_config(state, [project])
    env = {k: v for k, v in os.environ.items() if not re.match(r"npm_|XDG_|UV_|PNPM_", k)}
    env.update(HOME=str(home), PROTO_STATE=str(state), CI="1")
    r = subprocess.run(["bash", "-c", script], cwd=project, env=env, capture_output=True, text=True)
    inside = files(project / where)
    if r.returncode or not inside:
        return report("links/" + name, "INVALID", (r.stderr + r.stdout)[-200:])
    outside = {p.stat().st_ino: p for p in files(home)}
    linked = [p for p in inside if p.stat().st_ino in outside]
    # Edit in place, under the runner: every linked file, or a few others when none is linked.
    before = {p: p.read_bytes() for p in files(home)}
    victims = linked or inside[:5]
    edit = subprocess.run([runner, "chmod u+w " + " ".join("'%s'" % p for p in victims) + "; for f in " + " ".join("'%s'" % p for p in victims) + "; do echo edited >> $f || exit 1; done; echo EDITED"], cwd=project, env=env, capture_output=True, text=True)
    if "EDITED" not in edit.stdout:
        return report("links/" + name, "INVALID", edit.stderr[-200:])
    changed = [p for p, b in before.items() if p.read_bytes() != b]
    report("links/" + name, "%slinked, outside %schanged" % ("" if linked else "not ", "" if changed else "un"),
           "%d of %d project files linked, %d outside files changed%s" % (len(linked), len(inside), len(changed), ", e.g. " + str(changed[0]).replace(str(home), "~")[:90] if changed else ""))


def scan_cost(n=100000):
    """What it costs to look for such links before a command: count names per file, report those with a name elsewhere."""
    big = base / "big"
    for i in range(n // 200):
        d = big / ("d%d" % i)
        d.mkdir(parents=True)
        for j in range(200):
            (d / str(j)).touch()
    find = ["find", str(big), "-type", "f", "-links", "+1"]
    t = []
    for _ in range(4):
        a = time.time()
        subprocess.run(find, stdout=subprocess.DEVNULL)
        t.append(time.time() - a)
    print("scan for files with more than one link, %d files: %.2f s first, %.2f s after that" % (n, t[0], min(t[1:])))


try:
    for c in cases:
        if only.search(c[0]):
            run(*c) if shutil.which(c[1]) else print("%-42s untested, not installed: %s" % ("links/" + c[0], c[1]))
    if only.search("scan"):
        scan_cost()
finally:
    cleanup(base)
finish()
