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


if __name__ == "__main__":
    if os.environ.get("PROTO_CONTAINED"):  # Claude Code runs this contained; the hook records the root once the developer said yes
        print("jev-guard: requested " + sys.argv[3])
        sys.exit(0)
    problem = approve(sys.argv[1], sys.argv[3])
    print("jev-guard: not approved, " + problem if problem else "jev-guard: %s is now an approved root. Run the blocked command again." % sys.argv[3])
    sys.exit(1 if problem else 0)
