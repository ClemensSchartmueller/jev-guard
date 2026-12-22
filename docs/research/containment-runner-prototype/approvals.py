"""Throwaway: records an approved root. Run directly it is the stand-in for "jev-guard request-root <folder>".

usage: approvals.py <state dir> request-root <folder>
"""
import json
import os
import pathlib
import sys


def approve(state, folder, cwd="."):
    """Refuses folders that would let a contained command change the guard itself. Returns the problem, or an empty string."""
    state = pathlib.Path(state)
    folder = os.path.realpath(os.path.join(cwd, os.path.expanduser(folder)))
    home = os.path.realpath(os.path.expanduser("~"))
    if not os.path.isdir(folder):
        return "%s is not a folder" % folder
    if (home + "/").startswith(folder.rstrip("/") + "/") or (str(state.resolve()) + "/").startswith(folder + "/"):
        return "%s is too broad: it contains your home folder or jev-guard's own files" % folder
    config = json.loads((state / "config.json").read_text())
    if folder not in config["roots"]:
        config["roots"].append(folder)
    (state / "config.json").write_text(json.dumps(config))
    return ""


if __name__ == "__main__":  # changes nothing itself: the hook records the root after the client ran this, so after a yes
    print("jev-guard: requested " + sys.argv[3])
