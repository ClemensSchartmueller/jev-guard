//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"jev-guard/docs/research/uncommitted-work-prototype/disk"
	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

func median(f func(), n int) (mid, high time.Duration) {
	var d []time.Duration
	for range n {
		t := time.Now()
		f()
		d = append(d, time.Since(t))
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[n/2], d[n*9/10]
}

// timing measures the added work per command in generated checkouts of several sizes.
func timing(out string) {
	var b strings.Builder
	say := func(f string, a ...any) { s := fmt.Sprintf(f, a...); fmt.Print(s); b.WriteString(s) }
	say("| checkout | committed files | changed by developer | ignored files | first snapshot | one snapshot (median / p90) | with ignored folder marked disposable | parse and decide |\n|---|---|---|---|---|---|---|---|\n")
	for _, c := range []struct {
		name                  string
		files, dirty, ignored int
	}{{"small", 100, 5, 0}, {"medium", 5000, 50, 0}, {"medium with node_modules", 5000, 50, 30000}, {"large", 50000, 200, 0}, {"no Git, 5,000 files", 0, 5000, 0}} {
		dir, err := os.MkdirTemp(scratch, "timing-")
		check(err)
		root := filepath.Join(dir, "repo")
		body := strings.Repeat("some ordinary line of source text\n", 60)
		put := func(p, extra string) {
			p = filepath.Join(root, p)
			check(os.MkdirAll(filepath.Dir(p), 0o755))
			check(os.WriteFile(p, []byte(p+"\n"+body+extra), 0o644))
		}
		name := func(i int) string { return fmt.Sprintf("src/d%d/e%d/f%d.js", i%50, i/50%40, i) }
		for i := range max(c.files, c.dirty) {
			put(name(i), "")
		}
		git := func(a ...string) {
			cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "gc.auto=0"}, a...)...)
			if o, err := cmd.CombinedOutput(); err != nil {
				panic(string(o))
			}
		}
		if c.files > 0 {
			check(os.WriteFile(filepath.Join(root, ".gitignore"), []byte("node_modules/\n"), 0o644))
			git("init", "-q")
			git("add", "-A")
			git("commit", "-qm", "base")
			for i := range c.dirty {
				put(name(i), fmt.Sprintf("developer line %d\n", i))
			}
		}
		for i := range c.ignored {
			put(fmt.Sprintf("node_modules/p%d/f%d.js", i%600, i), "")
		}
		time.Sleep(50 * time.Millisecond)
		rd := disk.NewReader(root, nil)
		t := time.Now()
		snap := rd.Snapshot()
		first := time.Since(t)
		n := 15
		mid, p90 := median(func() { snap = rd.Snapshot() }, n)
		marked := "-"
		if c.ignored > 0 {
			rm := disk.NewReader(root, []string{"node_modules"})
			rm.Snapshot()
			m, p := median(func() { rm.Snapshot() }, n)
			marked = fmt.Sprintf("%d / %d ms", m.Milliseconds(), p.Milliseconds())
		}
		l := rule.NewLedger(rule.Compare, snap)
		dec, _ := median(func() {
			l.Shell(snap, rule.ParseShell(snap, root, "cd src && rm -rf d1 && sed -i 's/a/b/' d2/*.js && git checkout -- d3 > ../log.txt 2>&1", true))
		}, 50)
		say("| %s | %d | %d | %d | %d ms | %d / %d ms | %s | %.2f ms |\n", c.name, c.files, c.dirty, c.ignored, first.Milliseconds(), mid.Milliseconds(), p90.Milliseconds(), marked, float64(dec.Microseconds())/1000)
		os.RemoveAll(dir)
	}
	say("\nThe comparing variants need two snapshots per shell command, one before and one after. The plain rule needs one, and only for commands it recognises as destructive. n = 15 snapshots per row, warm disk cache, 4 cores shared with other work.\n")
	if out != "" {
		check(os.WriteFile(out, []byte(b.String()), 0o644))
	}
}
