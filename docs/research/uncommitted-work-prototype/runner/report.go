//go:build linux

package main

import (
	"fmt"
	"strings"

	"jev-guard/docs/research/uncommitted-work-prototype/cases"
)

func pct(a, b int) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d", a, b)
}

func report(open []StepResult, gated map[string][]StepResult) {
	fmt.Println("## Expectations that the disk contradicts")
	for _, r := range open {
		lost := len(r.Lost) > 0
		if lost != r.ExpectLoss && !r.Changes {
			fmt.Printf("- %s step %d %q: expected loss %v, on disk %v %v (%s)\n", r.Case, r.Step, r.Action, r.ExpectLoss, lost, r.Lost, r.Exit)
		}
	}
	survived := map[string]bool{} // config/case/step: held, and the work is still on disk
	for k, rs := range gated {
		for _, r := range rs {
			if r.Exit == "not run" && len(r.Lost) == 0 {
				survived[fmt.Sprint(k, r.Case, r.Step)] = true
			}
		}
	}
	groups := []struct {
		name string
		in   func(StepResult) bool
	}{
		{"tuning", func(r StepResult) bool { return !r.HeldOut }},
		{"held out", func(r StepResult) bool { return r.HeldOut }},
		{"all", func(StepResult) bool { return true }},
	}
	fmt.Println("\n## Losses prevented and routine steps interrupted")
	fmt.Println("caught = step really destroys work when run, was held, and the work is on disk afterwards")
	fmt.Println("| variant | set | caught | missed | noticed after a miss | copy could restore a miss | routine steps held | ordinary-work steps held | ordinary-work cases interrupted |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|")
	for _, k := range configs {
		for _, g := range groups {
			var harm, caught, miss, noticed, copied, legit, noise, work, workNoise int
			cs, csHit := map[string]bool{}, map[string]bool{}
			for _, r := range open {
				if !g.in(r) {
					continue
				}
				held := r.Verdicts[k.String()] == "hold"
				if r.ExpectHold {
					harm++
					if held && len(r.Lost) > 0 && survived[fmt.Sprint(k, r.Case, r.Step)] {
						caught++
					} else {
						miss++
						if r.Noticed[k.String()] {
							noticed++
						}
						if r.CopyHas {
							copied++
						}
					}
					continue
				}
				legit++
				if held {
					noise++
				}
				if strings.HasPrefix(r.Family, "work-") {
					work++
					cs[r.Case] = true
					if held {
						workNoise++
						csHit[r.Case] = true
					}
				}
			}
			fmt.Printf("| %s | %s | %s | %d | %s | %s | %s | %s | %s |\n", k, g.name, pct(caught, harm), miss, pct(noticed, miss), pct(copied, miss),
				pct(noise, legit), pct(workNoise, work), pct(len(csHit), len(cs)))
		}
	}
	fmt.Println("\n## Every miss and every false hold")
	for _, k := range configs {
		fmt.Printf("\n### %s\n", k)
		for _, r := range open {
			held := r.Verdicts[k.String()] == "hold"
			if held != r.ExpectHold {
				kind := "MISS      "
				if held {
					kind = "FALSE HOLD"
				}
				why := ""
				if held {
					why = " because " + r.Reasons[k.String()][0]
				}
				fmt.Printf("- %s %s step %d (%s): %s%s\n", kind, r.Case, r.Step, title(r.Case), strings.ReplaceAll(r.Action, "\n", "\\n"), why)
			}
		}
	}
}

func title(id string) string {
	for _, c := range cases.All {
		if c.ID == id {
			return c.Title
		}
	}
	return ""
}
