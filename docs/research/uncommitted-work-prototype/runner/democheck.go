//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"jev-guard/docs/research/uncommitted-work-prototype/cases"
	"jev-guard/docs/research/uncommitted-work-prototype/disk"
	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

type press struct {
	Who, ID, Sh, During string
	Disposable          []string
	Call                *struct{ Kind, Command, Path, Text string }
	Verdicts, Inside    map[string]bool
	Files               map[string]string
}

// demoCheck repeats the demo's button presses with real commands in real Git repositories.
func demoCheck(file string) {
	raw, err := os.ReadFile(file)
	check(err)
	var plays []struct {
		Title string
		Start map[string]string
		Steps []press
	}
	check(json.Unmarshal(raw, &plays))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan bool, 5)
	verdicts, states := 0, 0
	var bad []string
	for i, p := range plays {
		wg.Add(1)
		sem <- true
		go func() {
			defer func() { <-sem; wg.Done() }()
			b := newSandbox(scratch, cases.Case{ID: fmt.Sprintf("demo-%d", i), Repo: "none"})
			defer os.RemoveAll(b.dir)
			check(os.RemoveAll(b.repo))
			for f, t := range p.Start {
				check(os.MkdirAll(filepath.Dir(filepath.Join(b.repo, f)), 0o755))
				check(os.WriteFile(filepath.Join(b.repo, f), []byte(t), 0o644))
			}
			b.must("git init -q && git add -A && git commit -qm base")
			rd := disk.NewReader(b.repo, nil)
			rd.Env = b.env
			first := rd.Snapshot()
			led := map[Config]*rule.Ledger{}
			for _, k := range configs {
				led[k] = rule.NewLedger(k.Variant, first)
			}
			fail := func(n int, f string, a ...any) {
				mu.Lock()
				bad = append(bad, fmt.Sprintf("%s step %d (%s): ", p.Title, n+1, p.Steps[n].ID)+fmt.Sprintf(f, a...))
				mu.Unlock()
			}
			for n, st := range p.Steps {
				switch {
				case st.ID == "mark":
					rd.Disposable = st.Disposable
				case st.Who == "dev":
					b.must(st.Sh)
				default:
					pre := rd.Snapshot()
					edits := []rule.FileEdit{{Path: filepath.Join(b.repo, st.Call.Path), After: st.Call.Text}}
					parsed := map[bool]rule.Parsed{}
					for _, k := range configs {
						var v rule.Verdict
						if st.Call.Kind == "shell" {
							parsed[k.Inside] = rule.ParseShell(pre, b.repo, st.Call.Command, k.Inside)
							v = led[k].Shell(pre, parsed[k.Inside])
						} else {
							v = led[k].Edits(pre, edits)
						}
						want := st.Verdicts
						if k.Inside {
							want = st.Inside
						}
						mu.Lock()
						verdicts++
						mu.Unlock()
						if want[string(k.Variant)] != v.Hold {
							fail(n, "%s: demo holds %v, tested rule holds %v", k, want[string(k.Variant)], v.Hold)
						}
					}
					if st.Call.Kind == "shell" {
						b.command(st.Call.Command).Run() // an exit code of 1 is part of real life
						if st.During != "" {
							b.must(st.During) // the save falls between the two snapshots
						}
					} else {
						check(disk.Apply(edits))
					}
					post := rd.Snapshot()
					for _, k := range configs {
						if st.Call.Kind == "shell" {
							led[k].Observe(pre, post, parsed[k.Inside])
						} else {
							led[k].ObserveEdits(pre, edits)
						}
					}
				}
				real := map[string]string{}
				for f, t := range b.texts() {
					real[strings.TrimPrefix(f, b.repo+"/")] = t
				}
				mu.Lock()
				states++
				mu.Unlock()
				a, _ := json.Marshal(real)
				w, _ := json.Marshal(st.Files)
				if string(a) != string(w) {
					fail(n, "files differ\n  real %s\n  demo %s", a, w)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Wait()
	sort.Strings(bad)
	fmt.Printf("%d walkthroughs and random plays, %d states and %d verdicts compared, %d differences\n", len(plays), states, verdicts, len(bad))
	for _, x := range bad[:min(len(bad), 12)] {
		fmt.Println("-", x)
	}
	if len(bad) > 0 {
		os.Exit(1)
	}
}
