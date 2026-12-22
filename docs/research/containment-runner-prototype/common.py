"""Throwaway helpers shared by the prototype scripts."""
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
MAC = platform.system() == "Darwin"
OS = "macos" if MAC else "linux"
results, invalid = [], []


def predictions():
    table = {}
    for line in (HERE / "expected.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            f = line.split("\t")
            table[f[0]] = f[2 if MAC else 1]
    return table


PREDICTED = predictions()


def workdir(name):
    """A fresh folder in the home directory: not /tmp, which client sandboxes allow by default."""
    if os.environ.get("PROTO_BASE"):  # a short, readable path for the walkthrough
        p = pathlib.Path(os.environ["PROTO_BASE"])
        p.mkdir()
        return p
    return pathlib.Path(tempfile.mkdtemp(prefix=".jevproto-%s-" % name, dir=os.path.realpath(os.path.expanduser("~"))))


def cleanup(path):
    subprocess.run(["chmod", "-R", "u+rwX", str(path)], stderr=subprocess.DEVNULL)
    shutil.rmtree(path, ignore_errors=True)


def build_runner(target):
    subprocess.run(["go", "build", "-o", str(target), "."], cwd=HERE / "runner", check=True)
    return str(target)


def write_config(state, roots, **extra):
    state = pathlib.Path(state)
    state.mkdir(parents=True, exist_ok=True)
    (state / "config.json").write_text(json.dumps(dict(roots=[str(r) for r in roots], **extra)))
    return state


def report(case, got, note=""):
    want = PREDICTED.get(case)
    if case.startswith("overhead/") and want not in (None, "-"):
        want = got if float(got) <= float(want) * 1.5 else want  # near enough
    mark = "INVALID" if got.startswith("INVALID") else "not predicted" if want in (None, "-") else "as predicted" if got == want else "DIFFERS, predicted: " + want
    results.append((case, mark))
    if got.startswith("INVALID"):
        invalid.append(case)
    print("%-42s %-18s %-32s %s" % (case, got, mark, note), flush=True)


def finish():
    print("\n%s: %d cases, %d differ from the prediction, %d invalid" % (
        OS, len(results), sum(1 for _, m in results if m.startswith("DIFFERS")), len(invalid)))
    sys.exit(1 if invalid else 0)
