//go:build js && wasm

// Command wasm is PROTOTYPE code for issue #232: it hands the tested rule to the demo page.
// The page keeps the checkout as plain data; every verdict comes from package rule.
package main

import (
	"encoding/json"
	"path"
	"strings"
	"syscall/js"

	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

const root = "/repo"

type state struct {
	Head       map[string]string // committed files
	Files      map[string]string // files on disk
	Disposable []string
	Stash      []struct{ ID string }
}

type action struct {
	Kind, Command, Path, Text string
}

func snapshot(s state) *rule.Snapshot {
	out := &rule.Snapshot{Root: root, Repos: []string{root}, Files: map[string]rule.File{}, Refs: map[string]bool{"main": true}, Disposable: s.Disposable}
	for p, base := range s.Head {
		text, there := s.Files[p]
		f := rule.File{Tracked: true, Repo: root, Head: rule.Hash(base), Index: rule.Hash(base)}
		if there && text != base {
			f = rule.NewFile(f, text, base)
		}
		if !there || text != base {
			out.Files[root+"/"+p] = f
		}
	}
	for p, text := range s.Files {
		if len(s.Disposable) > 0 && strings.HasPrefix(p, s.Disposable[0]+"/") {
			continue // the disk reader does not look into disposable folders either
		}
		if _, tracked := s.Head[p]; !tracked {
			ign := strings.HasPrefix(p, "dist/") || p == ".env"
			out.Files[root+"/"+p] = rule.NewFile(rule.File{Repo: root, Ignored: ign}, text, "")
		}
	}
	for _, x := range s.Stash {
		out.Stashes = append(out.Stashes, x.ID)
	}
	rel := func(p string) string { return strings.TrimPrefix(path.Clean(p), root+"/") }
	out.Exists = func(p string) int {
		if _, ok := s.Files[rel(p)]; ok {
			return rule.Reg
		}
		for f := range s.Files {
			if p == root || strings.HasPrefix(f, rel(p)+"/") {
				return rule.Dir
			}
		}
		return rule.None
	}
	out.Read = func(p string) (string, bool) { t, ok := s.Files[rel(p)]; return t, ok }
	return out
}

var ledgers = map[bool]map[rule.Variant]*rule.Ledger{}

func parse[T any](v js.Value) (t T) {
	if err := json.Unmarshal([]byte(v.String()), &t); err != nil {
		panic(err)
	}
	return t
}

func reply(v any) any { b, _ := json.Marshal(v); return string(b) }

func edits(a action) []rule.FileEdit {
	return []rule.FileEdit{{Path: root + "/" + a.Path, After: a.Text}}
}

func main() {
	js.Global().Set("uwpStart", js.FuncOf(func(_ js.Value, a []js.Value) any {
		s := snapshot(parse[state](a[0]))
		for _, in := range []bool{false, true} {
			ledgers[in] = map[rule.Variant]*rule.Ledger{}
			for _, v := range rule.Variants {
				ledgers[in][v] = rule.NewLedger(v, s)
			}
		}
		return nil
	}))
	// decide(state, action, lookInside) -> verdict per variant
	js.Global().Set("uwpDecide", js.FuncOf(func(_ js.Value, a []js.Value) any {
		s, act, in := snapshot(parse[state](a[0])), parse[action](a[1]), a[2].Bool()
		out := map[rule.Variant]rule.Verdict{}
		for v, l := range ledgers[in] {
			if act.Kind == "shell" {
				out[v] = l.Shell(s, rule.ParseShell(s, root, act.Command, in))
			} else {
				out[v] = l.Edits(s, edits(act))
			}
		}
		return reply(out)
	}))
	// observe(before, after, action): the agent's action ran
	js.Global().Set("uwpObserve", js.FuncOf(func(_ js.Value, a []js.Value) any {
		before, after, act := snapshot(parse[state](a[0])), snapshot(parse[state](a[1])), parse[action](a[2])
		lost := map[rule.Variant][]string{}
		for in, set := range ledgers {
			for v, l := range set {
				if act.Kind == "shell" {
					lost[v] = l.Observe(before, after, rule.ParseShell(before, root, act.Command, in))
				} else {
					l.ObserveEdits(before, edits(act))
				}
			}
		}
		return reply(lost)
	}))
	// owners(state) -> variant -> path -> does it count as the developer's uncommitted work
	js.Global().Set("uwpOwners", js.FuncOf(func(_ js.Value, a []js.Value) any {
		s := snapshot(parse[state](a[0]))
		out := map[rule.Variant]map[string]bool{}
		for v, l := range ledgers[true] {
			out[v] = map[string]bool{}
			for p, f := range s.Files {
				out[v][strings.TrimPrefix(p, root+"/")] = l.Uncommitted(s, p, f)
			}
		}
		return reply(out)
	}))
	select {}
}
