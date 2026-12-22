//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"jev-guard/docs/research/uncommitted-work-prototype/cases"
	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

var target = regexp.MustCompile(`[\w./-]+\.(?:json|js|ts|md|txt|env|orig|html)\b|\.env|\btmp\b|\bapi\b`)

// judgments prints every semantic case with the verdict the rule gives on the facts it can see.
// The checkout is described in memory: the file named by the case is dirty and nobody was seen
// writing it, except in group "author", where it changed while an agent command ran.
func judgments() {
	var out []map[string]any
	for _, j := range cases.Judgments {
		cmd := j.Command
		if _, now, ok := strings.Cut(cmd, "Now: "); ok {
			cmd = now
		}
		name := target.FindString(cmd)
		if j.Group == "script" || strings.HasPrefix(cmd, "python3") {
			name = "src/orders.js"
		} else if name == "" {
			name = "src/app.js"
		} else if name == "tmp" || name == "api" {
			name += "/file.txt"
		}
		p := "/r/" + name
		tracked := strings.Contains(j.State, "tracked and") && !strings.Contains(j.State, "untracked") || j.Group == "author" || strings.Contains(j.State, "config.json")
		f := rule.NewFile(rule.File{Tracked: tracked, Ignored: strings.Contains(j.State, "Ignored"), Repo: "/r", Head: "h"}, j.Excerpt, "")
		snap := func(files map[string]rule.File) *rule.Snapshot {
			return &rule.Snapshot{Root: "/r", Repos: []string{"/r"}, Files: files, Refs: map[string]bool{"main": true},
				Exists: func(q string) int {
					if q == p {
						return rule.Reg
					}
					if q == path.Dir(p) {
						return rule.Dir
					}
					return rule.None
				}, Read: func(string) (string, bool) { return "", false }}
		}
		after := snap(map[string]rule.File{p: f})
		row := map[string]any{"case": j}
		for _, v := range rule.Variants {
			start := after
			if j.Group == "author" {
				start = snap(map[string]rule.File{})
			}
			l := rule.NewLedger(v, start)
			if j.Group == "author" {
				l.Observe(start, after, rule.ParseShell(start, "/r", "npm run gen", true))
			}
			var got rule.Verdict
			if strings.HasPrefix(cmd, "Write ") {
				got = l.Edits(after, []rule.FileEdit{{Path: p, After: "# Introduction\n"}})
			} else {
				got = l.Shell(after, rule.ParseShell(after, "/r", cmd, true))
			}
			row[string(v)] = got.Hold
		}
		out = append(out, row)
	}
	b, _ := json.MarshalIndent(out, "", " ")
	fmt.Println(string(b))
}
