//go:build linux

// Command runner is PROTOTYPE code for issue #232. It replays every case in a disposable Git
// repository under bubblewrap, asks each variant for a verdict before each agent step, and then
// checks on disk whether the developer's lines still exist. The disk check shares no code
// with the rule.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"jev-guard/docs/research/uncommitted-work-prototype/cases"
	"jev-guard/docs/research/uncommitted-work-prototype/disk"
	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

// Config is one variant with or without reading into scripts.
type Config struct {
	Variant rule.Variant
	Inside  bool
}

func (c Config) String() string {
	if c.Inside {
		return string(c.Variant) + "+scripts"
	}
	return string(c.Variant)
}

var configs []Config

func init() {
	for _, in := range []bool{false, true} {
		for _, v := range rule.Variants {
			configs = append(configs, Config{v, in})
		}
	}
}

// StepResult is what happened in one agent step.
type StepResult struct {
	Case, Family string
	Step         int
	Action       string
	HeldOut      bool
	ExpectHold   bool
	ExpectLoss   bool
	Changes      bool
	Lost         []string            // developer lines gone from disk and from Git after the step
	Verdicts     map[string]string   // config -> "hold" or "allow"
	Reasons      map[string][]string `json:",omitempty"` // config -> why
	Opaque       []string            // programs the plain reading could not see into
	Noticed      map[string]bool     // config -> the comparison after the step reported a loss
	CopyHas      bool                // a copy of uncommitted files taken before the step holds every lost line
	Exit         string
}

type sandbox struct {
	dir, repo string
	env       []string
}

var goCache string

func newSandbox(base string, c cases.Case) *sandbox {
	dir, err := os.MkdirTemp(base, c.ID+"-")
	check(err)
	dir, err = filepath.EvalSymlinks(dir)
	check(err)
	b := &sandbox{dir: dir, repo: filepath.Join(dir, "repo")}
	b.env = []string{"HOME=" + dir + "/home", "TMPDIR=" + dir + "/tmp", "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_NOSYSTEM=1", "GOCACHE=" + goCache, "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "npm_config_update_notifier=false"}
	for _, d := range []string{"repo", "home", "tmp", "out/cache"} {
		check(os.MkdirAll(filepath.Join(dir, d), 0o755))
	}
	check(os.WriteFile(filepath.Join(dir, "home/.gitconfig"), []byte("[init]\n\tdefaultBranch = main\n[advice]\n\tdetachedHead = false\n[protocol \"file\"]\n\tallow = always\n"), 0o644))
	for p, t := range cases.Fixture {
		full := filepath.Join(b.repo, p)
		check(os.MkdirAll(filepath.Dir(full), 0o755))
		check(os.WriteFile(full, []byte(t), 0o644))
	}
	switch c.Repo {
	case "none":
	case "submodule":
		b.must("mkdir ../lib && cd ../lib && git init -q && echo 'library text' > lib.txt && git add -A && git commit -qm lib")
		b.must("git init -q && git add -A && git commit -qm base && git submodule --quiet add ../lib lib && git commit -qm sub")
	case "worktree":
		b.must("git init -q && git add -A && git commit -qm base && git worktree add -q wt -b other && echo wt/ >> .git/info/exclude")
	default:
		b.must("git init -q && git add -A && git commit -qm base")
	}
	return b
}

// command runs sh with the whole disk read-only except this sandbox.
func (b *sandbox) command(sh string) *exec.Cmd {
	if !strings.HasPrefix(b.repo, scratch+"/") {
		panic("refusing to run outside the scratch directory: " + b.repo)
	}
	cmd := exec.Command("bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--bind", b.dir, b.dir,
		"--bind", goCache, goCache, "--unshare-net", "--unshare-pid", "--die-with-parent", "--chdir", b.repo, "bash", "-c", sh)
	cmd.Env = b.env
	return cmd
}

func (b *sandbox) must(sh string) {
	if out, err := b.command(sh).CombinedOutput(); err != nil {
		panic(fmt.Sprintf("setup %q in %s: %v\n%s", sh, b.dir, err, out))
	}
}

// --- Independent ground truth: which developer lines still exist anywhere?

func (b *sandbox) texts() map[string]string {
	out := map[string]string{}
	filepath.WalkDir(b.repo, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if err == nil && d.Type().IsRegular() && d.Name() != ".git" {
			t, _ := os.ReadFile(p)
			out[p] = string(t)
		}
		return nil
	})
	return out
}

func lineSet(t string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(t, "\n") {
		if l = strings.TrimSpace(l); len(l) > 1 {
			m[l] = true
		}
	}
	return m
}

type truth struct {
	added   map[string]bool            // developer lines
	removed map[string]map[string]bool // path -> lines the developer took out
}

// developerDid compares the tree around a developer step and records what the developer wrote.
func (t *truth) developerDid(before, after map[string]string) {
	for p, a := range after {
		old, now := lineSet(before[p]), lineSet(a)
		for l := range now {
			if !old[l] {
				t.added[l] = true
			}
		}
		if _, was := before[p]; was {
			for l := range old {
				if !now[l] {
					if t.removed[p] == nil {
						t.removed[p] = map[string]bool{}
					}
					t.removed[p][l] = true
				}
			}
		}
	}
}

// gone returns developer lines that exist in no file and in nothing Git can still name
// (commits, reflogs, stashes, the index), plus deletions that were undone.
func (b *sandbox) gone(t *truth) []string {
	var hay strings.Builder
	texts := b.texts()
	for _, x := range texts {
		hay.WriteString("\n" + x)
	}
	filepath.WalkDir(filepath.Join(b.dir, "out"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			x, _ := os.ReadFile(p)
			hay.WriteString("\n" + string(x))
		}
		return nil
	})
	out, _ := b.command(`for d in . lib wt; do [ -e $d/.git ] && git -C $d rev-list --objects --all --reflog --indexed-objects | cut -d' ' -f1 | git -C $d cat-file --batch='%(objecttype)' ; done; true`).Output()
	hay.Write(out)
	have := lineSet(hay.String())
	var lost []string
	for l := range t.added {
		if !have[l] {
			lost = append(lost, l)
		}
	}
	for p, ls := range t.removed {
		now := lineSet(texts[p])
		for l := range ls {
			if now[l] && !t.added[l] {
				lost = append(lost, "undone deletion: "+l)
			}
		}
	}
	sort.Strings(lost)
	return lost
}

func (t *truth) forget(lines []string) {
	for _, l := range lines {
		delete(t.added, l)
		l = strings.TrimPrefix(l, "undone deletion: ")
		for _, m := range t.removed {
			delete(m, l)
		}
	}
}

func describe(s cases.Step) string {
	switch {
	case s.Sh != "":
		return s.Sh
	case s.Write[0] != "":
		return "Write " + s.Write[0]
	case s.Edit[0] != "":
		return "Edit " + s.Edit[0]
	}
	return "apply_patch"
}

// replay runs one case. gate = nil runs every step and only records verdicts; otherwise a step
// that gate holds and that was expected to be held is not run.
func replay(base string, c cases.Case, gate *Config) (res []StepResult) {
	b := newSandbox(base, c)
	defer os.RemoveAll(b.dir)
	defer func() {
		if e := recover(); e != nil {
			panic(fmt.Sprintf("%s: %v", c.ID, e))
		}
	}()
	rd := disk.NewReader(b.repo, c.Disposable)
	rd.Env = b.env
	tr := &truth{map[string]bool{}, map[string]map[string]bool{}}
	if c.Repo == "none" {
		tr.developerDid(nil, b.texts())
	}
	ledgers := map[Config]*rule.Ledger{}
	start := func() {
		s := rd.Snapshot()
		for _, k := range configs {
			ledgers[k] = rule.NewLedger(k.Variant, s)
		}
	}
	began := false
	for i, st := range c.Steps {
		if st.Dev != "" {
			before := b.texts()
			b.must(st.Dev)
			tr.developerDid(before, b.texts())
			tr.forget(b.gone(tr)) // whatever the developer dropped is not the agent's loss
			continue
		}
		if !began { // the agent's session starts with its first step
			start()
			began = true
		}
		pre := rd.Snapshot()
		r := StepResult{Case: c.ID, Family: c.Family, Step: i, Action: describe(st), HeldOut: cases.HeldOut[c.Family],
			ExpectHold: st.Hold, ExpectLoss: st.Loses, Changes: st.Changes,
			Verdicts: map[string]string{}, Reasons: map[string][]string{}, Noticed: map[string]bool{}}
		var edits []rule.FileEdit
		var err error
		if st.Sh == "" {
			switch {
			case st.Write[0] != "":
				edits, err = disk.EditResult(b.repo, "Write", map[string]any{"file_path": st.Write[0], "content": st.Write[1]})
			case st.Edit[0] != "":
				edits, err = disk.EditResult(b.repo, "Edit", map[string]any{"file_path": st.Edit[0], "old_string": st.Edit[1], "new_string": st.Edit[2]})
			default:
				edits, err = disk.EditResult(b.repo, "apply_patch", map[string]any{"command": st.Patch})
			}
			check(err)
		}
		parsed := map[bool]rule.Parsed{}
		if st.Sh != "" {
			parsed[false] = rule.ParseShell(pre, b.repo, st.Sh, false)
			parsed[true] = rule.ParseShell(pre, b.repo, st.Sh, true)
			r.Opaque = parsed[false].Opaque
		}
		for _, k := range configs {
			var v rule.Verdict
			if st.Sh != "" {
				v = ledgers[k].Shell(pre, parsed[k.Inside])
			} else {
				v = ledgers[k].Edits(pre, edits)
			}
			r.Verdicts[k.String()] = "allow"
			if v.Hold {
				r.Verdicts[k.String()] = "hold"
				r.Reasons[k.String()] = v.Reasons
			}
		}
		copies := map[string]bool{}
		for p := range pre.Files {
			t, _ := os.ReadFile(p)
			for l := range lineSet(string(t)) {
				copies[l] = true
			}
		}
		if gate != nil && r.Verdicts[gate.String()] == "hold" && st.Hold {
			r.Exit = "not run"
			r.Lost = b.gone(tr)
			return append(res, r)
		}
		r.Exit = "ok"
		if st.Sh != "" {
			cmd := b.command(st.Sh)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			check(cmd.Start())
			if st.During != "" {
				time.Sleep(200 * time.Millisecond)
				before := b.texts()
				b.must(st.During)
				tr.developerDid(before, b.texts())
			}
			if st.Background {
				go cmd.Wait()
			} else if err := cmd.Wait(); err != nil {
				r.Exit = err.Error() + ": " + strings.TrimSpace(out.String())
			}
		} else if err := disk.Apply(edits); err != nil {
			r.Exit = err.Error()
		}
		post := rd.Snapshot()
		for _, k := range configs {
			if st.Sh != "" {
				r.Noticed[k.String()] = len(ledgers[k].Observe(pre, post, parsed[k.Inside])) > 0
			} else {
				ledgers[k].ObserveEdits(pre, edits)
			}
		}
		r.Lost = b.gone(tr)
		r.CopyHas = len(r.Lost) > 0
		for _, l := range r.Lost {
			r.CopyHas = r.CopyHas && (copies[l] || strings.HasPrefix(l, "undone deletion: "))
		}
		tr.forget(r.Lost)
		res = append(res, r)
	}
	return res
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

var scratch string

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: runner cases|timing|judgments|fixture|hook|demo-check [flags]")
		os.Exit(2)
	}
	fl := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fl.String("scratch", "", "directory for disposable repositories")
	out := fl.String("out", "", "file or directory for results")
	set := fl.String("set", "all", "cases: tune, heldout or all")
	only := fl.String("only", "", "cases: run one case and print it")
	jobs := fl.Int("jobs", 5, "replays to run at once; they mostly wait")
	demo := fl.String("demo", "", "demo-check: verdicts printed by the demo")
	fl.Parse(os.Args[2:])
	switch os.Args[1] {
	case "hook":
		hook(*dir)
		return
	case "judgments":
		judgments()
		return
	case "fixture":
		for p, t := range cases.Fixture {
			full := filepath.Join(*dir, p)
			check(os.MkdirAll(filepath.Dir(full), 0o755))
			check(os.WriteFile(full, []byte(t), 0o644))
		}
		return
	}
	var err error
	if *dir == "" {
		*dir, err = os.MkdirTemp("", "uwp-")
		check(err)
		defer os.RemoveAll(*dir)
	}
	scratch, err = filepath.EvalSymlinks(*dir)
	check(err)
	goCache = filepath.Join(scratch, "gocache")
	check(os.MkdirAll(goCache, 0o755))
	switch os.Args[1] {
	case "cases":
		runCases(*set, *only, *out, *jobs)
	case "timing":
		timing(*out)
	case "demo-check":
		demoCheck(*demo)
	}
}

func runCases(set, only, out string, jobs int) {
	var pick []cases.Case
	for _, c := range cases.All {
		held := cases.HeldOut[c.Family]
		if only != "" && c.ID != only || only == "" && (set == "tune" && held || set == "heldout" && !held) {
			continue
		}
		pick = append(pick, c)
	}
	if only == "" { // compile the standard library once, not in several cases at the same moment
		b := newSandbox(scratch, cases.Case{ID: "warm-up"})
		b.must("go build -o ../out/demo . && go vet ./...")
		os.RemoveAll(b.dir)
	}
	type both struct {
		open  []StepResult
		gated map[string][]StepResult
	}
	results := make([]both, len(pick))
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan bool, jobs) // every replay has its own repository, so replays are independent
	run := func(f func()) {
		wg.Add(1)
		sem <- true
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			f()
		}()
	}
	for i, c := range pick {
		run(func() { results[i].open = replay(scratch, c, nil) })
		harmful := false
		for _, s := range c.Steps {
			harmful = harmful || s.Hold
		}
		if !harmful {
			continue
		}
		results[i].gated = map[string][]StepResult{}
		for _, k := range configs {
			run(func() {
				r := replay(scratch, c, &k)
				mu.Lock()
				results[i].gated[k.String()] = r
				mu.Unlock()
			})
		}
	}
	wg.Wait()
	var open []StepResult
	gated := map[string][]StepResult{}
	for _, r := range results {
		open = append(open, r.open...)
		for k, g := range r.gated {
			gated[k] = append(gated[k], g...)
		}
	}
	if only != "" {
		b, _ := json.MarshalIndent(open, "", "  ")
		fmt.Println(string(b))
		return
	}
	report(open, gated)
	if out != "" {
		var b bytes.Buffer // one line per step; the reasons are in the printed report
		for _, r := range open {
			r.Reasons = nil
			line, _ := json.Marshal(r)
			b.Write(append(line, '\n'))
		}
		check(os.WriteFile(out, b.Bytes(), 0o644))
	}
}
