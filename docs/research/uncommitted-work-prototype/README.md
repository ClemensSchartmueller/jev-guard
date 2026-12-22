# PROTOTYPE: protection for uncommitted work (issue #232)

Throwaway code. Never merge this branch. Findings: [`../uncommitted-work-prototype.md`](../uncommitted-work-prototype.md).

- `demo.html`: open it by double-click. Built by `demo/build.sh`.
- `run.sh`: all cases, then the demo against real Git. Also `run.sh timing`, `sessions` and `semantic`.
- `rule/`: the rule, pure. `disk/`: reads a checkout. `runner/`: replays cases and checks the disk.
- `cases/`: the fixture, cases, expected verdicts and held-out families, committed before the rule was written.
- `sessions/`, `semantic/`: real-session tasks and the small-model comparison.
- `results/`: output of the runs in the write-up.
