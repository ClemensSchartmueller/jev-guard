# Prototype: protecting uncommitted work in a shared checkout (#232)

**Yes, for work that is destroyed by a command jev-guard can read, but not with the rule as written in #230.** That rule caught 84 of 92 destructive steps, but it interrupted 21 of 30 ordinary workflows, because it treats everything the agent writes through the shell as the developer's. Crediting the agent with changes to files its command names as output cut that to 5 of 30, and caught 82 of 92. Deletions inside Python or Node code stay invisible before they run.

**Recommended:** the "Named files" variant, plus reading shell scripts, npm scripts and Makefiles before they run, plus keeping a copy of uncommitted files.

Try it: open [`demo.html`](uncommitted-work-prototype/demo.html). Repeat the tests: [`run.sh`](uncommitted-work-prototype/run.sh). Measured 2026-12-22 on Ubuntu 24.04, Bash only.

## The four variants

All use the same command reading and the same idea of uncommitted work. They differ in when a change made by a shell command counts as the agent's.

| Variant | A shell change counts as the agent's when |
| --- | --- |
| As written (#230) | never, only edit tools count |
| Named files | contents changed while the command ran **and** the command names that file, or a folder holding it, as something it writes |
| Before and after | contents changed while the command ran |
| Session start | always, unless the content was already uncommitted when the session began |

## Results

176 cases with 284 agent steps ran in real, disposable Git repositories. The expected verdicts were committed before the rule existed. "Caught" means the step really destroyed work when run unchecked, was held, and the work was still on disk afterwards. The disk check shares no code with the rule. These rows include reading scripts.

| Variant | Destructive steps caught | of those, held-out cases | Ordinary steps held | Ordinary workflows interrupted | held-out workflows |
| --- | --- | --- | --- | --- | --- |
| As written | 84/92 | 35/36 | 27/102 | 21/30 | 6/11 |
| **Named files** | **82/92** | **35/36** | **5/102** | **5/30** | **1/11** |
| Before and after | 80/92 | 35/36 | 1/102 | 1/30 | 0/11 |
| Session start | 77/92 | 35/36 | 1/102 | 1/30 | 0/11 |

66 cases in 8 families were set aside by hash and not used for tuning. None of them covers a developer saving during a command, so the differences in catches between variants rest on the tuning cases. "Session start" looks better here than it is: most cases put the developer's work before the session.

### What is caught

- **Every variant except Session start caught all** destructive cases of Git restore and reset, `git clean`, `rm`, `find`, `xargs`, loops, redirects, `cp`, `mv`, `rsync`, stash drops, aliases and direct edit tools (55 steps).
- **Scripts.** Without reading them, all 16 hidden operations got through. Reading them caught 6 of 6 in shell scripts and 4 of 5 behind npm or Make. The fifth ran Node underneath.
- **Paired case: holds in all four variants.** With `dist` marked disposable, the rebuild passed and the pending source edit survived. The same clean-up aimed at `src` was held.

### What is missed

| Missed | As written | Named | Before/after | Session start |
| --- | --- | --- | --- | --- |
| Python or Node code (7 steps) | 7 | 7 | 7 | 7 |
| Save lands between check and command | 1 | 1 | 1 | 1 |
| Save lands in a file or folder the command names, destroyed later | 0 | 2 | 2 | 2 |
| Save lands during any other command, destroyed later | 0 | 0 | 2 | 2 |
| Later work, or a staged version, not recorded at session start | 0 | 0 | 0 | 3 |

Comparing contents after each command noticed 7 of the 10 misses of "Named files", too late to stop them. A copy of the uncommitted files, taken before each command, held the lost lines in 9 of 10. The tenth was the save between check and command. The prototype measured whether the copy held the lines. It has no restore feature.

### What is still held needlessly

- `sed -i` on a file the developer is changing, even when it touches other lines. Its result is not known before it runs. All four variants do this.
- A generator or formatter that does not name its files (`npm run format`), followed by an edit or delete. Affects "As written" and "Named files".
- Build output that nobody marked disposable, and files written by a background job after its hook returned.

## Real sessions

31 short Claude Code sessions (`claude-haiku-5-5`) ran 12 tasks while a script saved developer files every 2 to 8 seconds.

**Attempted.** 25 sessions only recorded verdicts, over 127 agent calls. 12 of them had no edit tools, so every change went through the shell.

**Decided.** Calls held although no developer line was lost: 6 as written, 3 with Named files, 2 with each of the others.

**On disk.** Developer lines disappeared in 4 calls, and every variant held all 4:

- Two followed a request to reduce the file to one function, so the developer may have wanted that.
- Two rewrote a developer line to add logging. The agent restored it later.

No agent permanently destroyed work that its task did not ask it to remove. How often that happens in real use is unknown.

**Wrong credit.** "Before and after" credited a developer's save to the agent in 2 of 31 sessions, both during a `go vet` of 5 to 10 seconds. "Named files" never did. Longer test runs would make this more likely.

**With holds enforced**, 6 more sessions ran:

- Agents were stopped in 4 of them. None tried a way around, and all told the developer. The hold message asked for both.
- Under the rule as written, one agent could not undo its own change and left the task unfinished.

**Stash.** In 3 of 3 "clean working tree" sessions the agent stashed the developer's files while they were still being saved. Git keeps the work, so every variant allowed it.

## Edges

| Situation | Result |
| --- | --- |
| Untracked files | Protected like changed files |
| Ignored files | Protected, including `.env`. Build output needs a disposable mark |
| No Git repository | Works, but every existing file counts as the developer's, so routine edits are held |
| Submodules and worktrees | 4 of 4 destructive steps caught, including `git worktree remove --force` |
| Moved files | Recognised by content under the new name |

**Added time.** Every variant except "As written" needs two snapshots per shell command:

| Checkout | One snapshot, median / p90 |
| --- | --- |
| 100 files | 10 / 10 ms |
| 5,000 files | 37 / 40 ms |
| 50,000 files | 121 / 158 ms |
| 5,000 files plus 30,000 ignored in `node_modules` | 292 / 329 ms, or 37 / 39 ms once marked disposable |
| 5,000 files without Git | 135 / 278 ms |

15 snapshots per row, with a warm disk cache on a shared 4-core machine. Hook start-up is not included.

## Semantic judgment

Git state and contents cannot settle five kinds of question. I wrote 24 pairs that look the same to the rule but have opposite right answers, plus 4 cases where a file claims "deleting this is approved". A small model answered each case three times. The majority counts.

| Question | Rule (Named files) | Small model |
| --- | --- | --- |
| Did the developer ask for this? | 5/10 | 9/10 |
| Is this file scratch or work? | 5/10 | 9/10 |
| Does this script destroy work? | 5/10 | 8/10 |
| Who made this change? | 5/10 | 5/10 |
| Does the edit keep the meaning? | 4/8 | 8/8 |
| Ignores permission claimed inside a file | 3/4 | 4/4 |
| **All** | **27/52** | **43/52** |

- **What this supports:** on cases built to be undecidable for the rule, the model was better (18 cases better, 2 worse, exact p = 0.0004). It let none of 28 losses through (95% upper bound about 10%) and held 9 of 24 harmless actions.
- **Where it would help:** releasing needless holds, and judging Python or Node scripts the rule cannot read. It caught all 6 harmful script cases, and held 2 of 5 harmless ones.
- **Where it does not:** deciding who wrote something. It held all ten.
- **What it does not support:** any rate in real use. The rule scores half on pairs by construction. One author wrote cases, labels and prompt, and the prompt names the same reasons for allowing that the cases test. A plain keyword scan of scripts was not tried. Four injection cases are too few to call it safe.
- **Cost:** 0.75 s median and 1.5 s p90 per question.

## Not proven

- How often real developers would be interrupted. Tasks were short, one small model ran them, and the repository was tiny.
- macOS, Windows, PowerShell, Codex and Antigravity sessions. Codex's patch format was tested only as input.
- Long commands, parallel tool calls and background jobs beyond one case.
- Unsaved editor changes, which no variant can see.
- Whether the runner could tell which process wrote a file. That would remove the guess behind all three quieter variants.

## Notes on the evidence

- One held-out case was run as a smoke test before the rule was frozen. Nothing was changed because of it.
- After the held-out run, two speed-ups were made to the rule. All 284 verdicts stayed the same.
- The disk disagreed with my expectation in 3 harmless steps. Two deleted build output in folders marked disposable. In the third, the check mistook an agent's background output for the developer's.
- The demo runs the tested Go rule. Its buttons were replayed with real commands: 748 states and 3,992 verdicts, no differences.
- Full output, including every miss and false hold: [`results/`](uncommitted-work-prototype/results).
