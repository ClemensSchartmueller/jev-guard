# Research: hook latency on v0.7.0 against the #113 baseline (#174)

**Question.** #113 measured the hook pipeline on Linux before any performance work, then estimated what each phase would save. Phase 1 shipped in v0.6.0 and Phase 2 in v0.7.0. What did they actually save, and what does that mean for the Phase 3 estimates in #170?

**Answer (Linux, low-RTT).** Phase 1 cut the heavy local work roughly in half or better: the 500-word `Bash` `echo` went from 39 ms to 22 ms, and `Write` prep from 32 / 96 ms to 10.5 / 28 ms (200 KB / 1 MB). Phase 2 moved every probed read-only command to the fast path, where it is decided in about 5 ms, as #113 estimated. Process startup and the simple fast path did **not** get faster. On this machine they are about 0.5 ms slower than v0.5.0. A full TypeSafe call through the hook costs **221 ms** on v0.5.0 and **203–209 ms** on v0.7.0 (medians of two passes), at the bottom of #113's 200–600 ms range. Phase 1 therefore saved 12–18 ms per TypeSafe call, less than the 21–51 ms #113 estimated. Each command Phase 2 moved to the fast path saves about 216 ms per call here (about 221 ms down to 5 ms, taking the small `Write` round trip as a stand-in for those commands' own TypeSafe calls), less than the 250–300 ms #113 estimated, because the round trip is shorter than #113's ~285 ms. The cold DNS + TCP + TLS connection costs 35 ms on both versions (#113: ~46 ms), as expected: Phases 1–2 did not change it. For #113's 50-call example session, the gate time falls from about 6.7 s to 4.3 s (−37%; #113 estimated −38%).

Measured 2026-12-10 at v0.7.0 (`9335dec`), 30 timed runs per workload after 3 warm-up runs. The startup and simple-fast-path rows were also repeated twice with 100 runs. The network rows come from later 30-run passes with the API key from the user config: one of v0.5.0 and two of the working tree (`e1e0130` and `d575ac0`: v0.7.0 plus the #173 session fix and this benchmark). The benchmark is [`scripts/hook-latency/run.sh`](../../scripts/hook-latency/run.sh).

## Method

### What is timed

`scripts/hook-latency/run.sh` builds `jev-guard` the way the release workflow does (`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w …"`, Go toolchain pinned from `go.mod`). A Go driver ([`scripts/hook-latency/main.go`](../../scripts/hook-latency/main.go)) then runs the binary once per sample, as Claude Code does, and times each run from `exec` to process exit: spawn, config load, hook decision, output and exit. Each run gets a `PreToolUse` payload on stdin, built in the shape Claude Code sends (`session_id`, `hook_event_name`, `permission_mode`, `tool_use_id`, `cwd`, `tool_name`, `tool_input`; no `transcript_path`, so no transcript is read). Each workload uses its own session, so a hold in one cannot change the session state of the next. The hook runs in a git workspace that the driver creates for the benchmark (one commit with a `README.md`), which is also the payload's `cwd`. A hold's nonzero exit counts as a normal result.

Before timing a payload, the driver asks `jev-guard eval --payload - --offline --json` which path it takes. That path goes in the `Path` column. On the working tree and tags with Phase 2, the run fails if a workload takes a path other than the expected one. The timings themselves come only from real hook runs, not from `eval`.

Per workload the driver reports the median and the nearest-rank 90th percentile.

Two rows are measured in-process rather than as hook runs, because neither is a separate workload in a hook:

- **Linux CA loading**: `BenchmarkReadTrustedSystemRoots` in `pkg/evaluator` is run with `-benchtime=1x -count=N`, so each sample is a single uncached load of the trusted roots (what the first HTTPS dial of every hook process pays). `run.sh` copies the benchmark into older refs that have the same function.
- **Cold DNS + TCP + TLS**: with an API key set, the driver resolves the TypeSafe host, opens a TCP connection and completes a TLS handshake, timing each step. It sends no HTTP request and no credentials.

The full TypeSafe round trip is a real hook run of a small `Write` (which goes to TypeSafe), with the key in that hook process's environment only.

### Isolation

jev-guard takes its state directory from the OS account home in `/etc/passwd`, not from `$HOME`. `run.sh` therefore runs the driver under bubblewrap, with a copy of `/etc/passwd` whose entry for the current UID points at a temp home, and with the real `~/.jevguard` (if any) hidden behind a tmpfs. `HOME` and `JEV_GUARD_HOME` also point into the temp directory, for older refs that read them. The driver refuses to run unless `jev-guard status` reports a state directory inside its temp directory. The temp directory is removed on exit.

### Baselines on the same machine

#113 does not say which machine it used. This machine is faster than #113's at process startup and slower at heavy work: v0.5.0 takes 3.8 ms here for `--version` (#113: 5.1 ms) and 96 ms for the 1 MB `Write` (#113: 66 ms). The phase-by-phase comparison below therefore uses v0.5.0 (the last release before Phase 1), v0.6.0 (Phase 1) and v0.7.0 (Phase 2), all measured on this machine with `run.sh --ref <tag>`. The #113 numbers are shown for reference only.

### Machine

| | |
| :--- | :--- |
| CPU | Intel Core i3-7100T @ 3.40 GHz, 4 logical CPUs |
| OS | Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, linux/amd64 |
| Go | go1.23.0 (pinned from `go.mod`), `CGO_ENABLED=0 -trimpath` |
| Commits | v0.5.0 `c639c6e`, v0.6.0 `6a4fe4a`, v0.7.0 `9335dec` |
| Runs | 30 timed + 3 warm-up per workload; startup and simple fast path repeated twice with 100 runs |
| Network | `api.typesafe.ai` from a low-RTT link: TCP connect 13.3 ms median (about one RTT); measured for v0.5.0 and the working tree, not v0.6.0 |

The machine was otherwise idle. Across repeated passes of the same tag, medians of the fast rows (startup, simple fast path, Phase 2 commands) moved by up to about 1.2 ms. Medians of the heavy rows moved by up to 7.5 ms: v0.5.0's 200 KB `Write` measured 31.8, 33.1 and 39.3 ms in three passes. Their p90s moved more. Treat differences of about 1 ms on fast rows, and of several ms on heavy rows, as noise unless the 100-run repeats show them too. The tables below were recorded before each workload got its own session in the driver; a later v0.5.0 and v0.7.0 pass with one session per workload agreed with them within 1.3 ms on every row.

## Results

Medians, with p90 in parentheses, in ms. "Estimate" is what #113 predicted after Phases 1–2, starting from its own baseline.

| Workload | #113 baseline | #113 estimate after Phases 1–2 | v0.5.0 here | v0.6.0 here (Phase 1) | **v0.7.0 here (Phase 2)** | Path on v0.7.0 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Process startup (`--version`) | 5.1 | not estimated | 3.8 (4.2) | 4.6 (5.2) | **4.4 (4.7)** | n/a |
| Simple fast path: `Read` | 6.0 | 4.5–5.5 | 4.4 (4.7) | 6.4 (8.2) | **5.0 (5.5)** | fast path |
| Simple fast path: `git status` | 6.0 | 4.5–5.5 | 4.8 (5.8) | 5.9 (6.5) | **5.1 (5.8)** | fast path |
| Heavy fast path: 500-word `Bash` `echo` | 41.7 | ~14 (11.7–16.7) | 38.8 (42.0) | 18.5 (24.4) | **21.7 (27.0)** | fast path |
| Large `Write` prep: 200 KB | 26.0 | ~6 | 31.8 (36.1) | 13.0 (16.7) | **10.5 (11.7)** | TypeSafe (held, no key) |
| Large `Write` prep: 1 MB | 66.4 | 1.4–46.4 | 96.2 (114.6) | 30.2 (34.7) | **28.4 (30.5)** | TypeSafe (held, no key) |
| Phase 2: `git log --oneline -50 \| head -20` | ~285 (TypeSafe) | ~5.3 | 22.0 (27.6) † | 4.5 (4.8) † | **5.1 (5.4)** | **fast path** |
| Phase 2: `git rev-parse HEAD` | ~285 (TypeSafe) | ~5.3 | 17.9 (20.0) † | 4.5 (5.8) † | **5.0 (5.5)** | **fast path** |
| Phase 2: `cat README.md` | ~285 (TypeSafe) | ~5.3 | 17.6 (20.4) † | 4.4 (4.8) † | **5.9 (7.5)** | **fast path** |
| Linux CA loading (one uncached load) | 11.3 | ~3.3, off the critical path | 8.2 (8.7) | 8.2 (13.1) | **6.4 (6.9)** | in-process |
| Cold DNS + TCP + TLS | ~46 | ~46 (unchanged until 3A) | 35.7 (39.8) ‡ | not measured | **35.2 (41.8); 35.1 (39.2)** ‡ | in-process |
| TypeSafe round trip: small `Write` (end-to-end hook) | ~200–600 | ~150–580 (11.3 ms CA + 10–40 ms less) | 221.3 (239.3) ‡ | not measured | **208.9 (228.3); 202.9 (230.0)** ‡ | TypeSafe |

Notes:

- **Rows with 100 runs.** For startup and the two simple fast-path rows, the v0.5.0 and v0.7.0 columns show the first of two 100-run repeats. The repeats agree within 0.2 ms. All other cells come from one 30-run pass per tag.
- **† No key means no round trip.** Before Phase 2 these commands go to TypeSafe. Without a key they are held without a network call, so these cells measure local preparation plus the hold, not the ~285 ms round trip that #113 counts as Phase 2's saving. The same applies to both `Write` rows on every version: they measure the "offline prep" that #113 named, up to the point where TypeSafe would be called.
- **Startup and the simple fast path got slower.** In both 100-run repeats v0.7.0 is 0.6 ms slower than v0.5.0 at startup (4.4 vs 3.8 ms) and 0.3–0.7 ms slower on the simple fast path. The simple fast path is still within #113's 4.5–5.5 ms estimate, but only because this machine starts processes faster than #113's. #113 gave no estimate for startup. The cause was not investigated.
- **Estimates for the `Write` rows.** #113 gives a single range for both sizes ("−20 to −65 ms"). The table applies −20 ms to 200 KB and the whole range to 1 MB. On this machine the measured savings against v0.5.0 are −21 ms (200 KB, at the bottom of that range) and −68 ms (1 MB, just past its top).
- **Heavy fast path.** −17 ms (−44%) against v0.5.0 on this machine, short of #113's −25 to −30 ms. v0.7.0 is about 3 ms slower than v0.6.0 here, but both p90s are wide (24–27 ms), so one 30-run pass cannot settle whether that difference is real.
- **CA loading.** Deduplication brought one load down from 8.2 to 6.4 ms here, not to the 3.3 ms #113 measured for the bundle alone. Since v0.6.0 the load runs during the TCP dial (`newJudgeTransport` in `pkg/evaluator/transport.go`), so it is part of the round-trip row but cannot be separated from the connection time there.
- **‡ Network rows.** The v0.7.0 column shows both working-tree passes (`e1e0130`, then `d575ac0`); the v0.5.0 column is one `--ref v0.5.0` pass. These passes' local rows agreed with the tables' columns within noise. The cold connection splits into DNS 0.6–0.7 ms, TCP 12.1–13.3 ms and TLS 21.4–22.3 ms (medians), the same on both versions. The DNS time is small because the local resolver (systemd-resolved) had the name cached, so the row measures "cold TCP + TLS" more than a DNS miss. The round trip covers spawn, local evaluation, CA loading (overlapped with the dial), connection, request and inference: about 40 ms of process and connection setup and about 165–180 ms of request and inference. The first v0.7.0 pass was made before the driver checked that TypeSafe answered; a later online `eval` of the same payload got judgments back in 220 ms, which matches its median. The v0.5.0 pass and the second v0.7.0 pass made that check before timing and passed it. The round trip includes TypeSafe's own processing, which can vary between passes; the three passes ran within minutes of each other. The 12–18 ms Phase 1 saving is about the size of the p90 spread, so it should be read as approximate.
- **Phase 2 path check.** `eval --offline --json` reports all three Phase 2 commands as decided by the fast path on v0.7.0, and as sent to TypeSafe on v0.5.0 and v0.6.0.

## What this implies for the Phase 3 estimates

These are observations for the design work in #170, not recommendations.

- **3A, fast-path calls.** On Linux, the floor of a one-shot hook process is now about 4.4 ms (startup) and a simple fast-path decision adds about 0.6 ms on top. #113 estimated that a daemon saves 4.5–5 ms per fast-path call; the measured per-process floor here is of the same size. Because startup grew by 0.6 ms between v0.5.0 and v0.7.0, the share a daemon could remove has grown slightly.
- **3A, heavy local work.** The 500-word `echo` (22 ms) and `Write` prep (10.5 / 28 ms) are evaluation work, not startup. A daemon removes the spawn and the config load but not this work, unless the evaluation itself changes.
- **3A, TypeSafe calls.** What 3A could save on a TypeSafe call is the cold connection (35 ms here) plus the process floor (4.4 ms): about 40 ms of the 203–209 ms round trip, or about 19%. #113 estimated −50 ms on Linux low-RTT. CA loading (6.4 ms) overlaps with the TCP dial, so it adds little on top. On a link with a higher RTT the connection share grows, because TCP and TLS each cost about one RTT or more.
- **3B, judgment cache.** A hit avoids the whole round trip, which is 203–209 ms here, minus the local work it still has to do: about 200 ms for a simple repeated call against #113's −230 to −280 ms. With 3A also in place, the connection is already warm, so 3B's own share of that is about 165 ms (request and inference). A cache hit still runs the full local enforcement, which costs what the fast path does here: about 0.6 ms for a simple call, 22 ms for the heavy one, and more for a large `Write`.
- **Session totals.** #113's 50-call session (20 existing fast-path calls, 10 newly fast-pathed, 10 repeated dev commands, 10 unique semantic calls) comes to about 6.7 s of gate time on v0.5.0 here (20 calls at ~4.3 ms, 30 at ~221 ms) and about 4.3 s on v0.7.0 (30 calls at ~5 ms, 20 at ~206 ms): −37%. #113 estimated 9.52 s → 5.89 s (−38%), assuming ~285 ms per TypeSafe call. The relative saving matches; the absolute times are lower because the round trip is. On v0.7.0 the 20 TypeSafe calls are 97% of the total, so the Phase 3 savings that touch TypeSafe calls dominate.

## Still missing

- **Network rows for v0.6.0, and more passes.** The network rows have one v0.5.0 pass and two v0.7.0 passes, and none for v0.6.0. To add them, run `scripts/hook-latency/run.sh --ref v0.6.0`, or repeat any other pass.

  `run.sh` takes the key from `TYPESAFE_API_KEY` or, when that is unset, from `api_key` (or `typesafe_api_key`) in `~/.jevguard/.jevguard.json`, the same precedence jev-guard uses. The sandbox hides the real `~/.jevguard`, so `run.sh` opens the user config before entering it and passes the driver the open file descriptor. The driver keeps the key in memory and passes it only to the environment of the round-trip hook and its one check request. It never prints the key or writes it to disk, and the cold-connection probe sends no credentials. The output header says where the key came from. Only the key is taken from the user config; `base_url` and `model` stay at their defaults. Each run makes `runs + warmup + 1` (34 by default) real TypeSafe requests.

- **High RTT.** Run the same commands from a host far from `api.typesafe.ai`, or add delay on a test machine (for example `tc qdisc add dev <iface> root netem delay 100ms`, removed afterwards with `tc qdisc del dev <iface> root`). Record the RTT (`ping` or the driver's TCP time) next to the results.

- **Windows.** `run.sh` is Linux-only: it isolates the account home with bubblewrap and a replaced `/etc/passwd`. The driver itself builds and runs on Windows (`GOOS=windows go vet` is clean). On Windows, jev-guard takes the home from the user profile (`user.Current`), so isolation needs a disposable local account, not a sandbox trick:
  1. Create a throwaway local user and start a shell as that user (`runas /user:bench cmd`).
  2. As that user: `go build -trimpath -o jev-guard.exe .` and `go build -o hook-latency.exe ./scripts/hook-latency`.
  3. `hook-latency.exe -bin jev-guard.exe -work %USERPROFILE%`. The driver checks that `jev-guard status` reports a state directory inside `-work`, which is true for the throwaway profile. The CA row reads "not measured", which is correct: Windows uses the native certificate verifier.
  4. Record whether Defender real-time protection is on: it scans every spawned process and is the main reason #113 expected 30–100 ms startup on Windows. Delete the account afterwards.

  A Windows version of `run.sh` would wrap these steps. A script cannot replace the account home in place on Windows, so it would need to create and later remove the account itself.
