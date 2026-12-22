// Package disk is PROTOTYPE code for issue #232: it fills a rule.Snapshot from a real checkout.
package disk

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"jev-guard/docs/research/uncommitted-work-prototype/rule"
)

const maxLines = 1 << 20 // larger files are compared as a whole only

type cached struct {
	Size  int64
	Mtime int64
	Head  string
	File  rule.File
}

// Reader gathers snapshots and remembers hashes of files whose size and time did not change.
type Reader struct {
	Root       string
	Disposable []string
	Cache      map[string]cached
	Env        []string
	Hashed     int // files read since the reader was made
}

func NewReader(root string, disposable []string) *Reader {
	return &Reader{Root: root, Disposable: disposable, Cache: map[string]cached{}, Env: os.Environ()}
}

func (r *Reader) git(dir string, stdin []byte, args ...string) []byte {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(append([]string{}, r.Env...), "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, _ := cmd.Output()
	return out
}

func lines(b []byte) []string {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Static reads what only commands like checkout and stash need.
func (r *Reader) static(s *rule.Snapshot) {
	s.Refs, s.Aliases = map[string]bool{}, map[string]string{}
	for _, l := range lines(r.git(r.Root, nil, "for-each-ref", "--format=%(refname:short)")) {
		s.Refs[l] = true
	}
	for _, l := range lines(r.git(r.Root, nil, "config", "--get-regexp", `^alias\.`)) {
		k, v, _ := strings.Cut(l, " ")
		s.Aliases[strings.TrimPrefix(k, "alias.")] = v
	}
	if s.Refs["stash"] {
		s.Stashes = lines(r.git(r.Root, nil, "rev-list", "-g", "refs/stash"))
	}
}

// Snapshot reads the whole state of the approved root.
func (r *Reader) Snapshot() *rule.Snapshot {
	s := &rule.Snapshot{Root: r.Root, Files: map[string]rule.File{}, Disposable: r.Disposable}
	Attach(s)
	if _, err := os.Stat(filepath.Join(r.Root, ".git")); err != nil {
		r.walk(s, r.Root, rule.File{})
		return s
	}
	r.static(s)
	r.repo(s, r.Root)
	return s
}

// Attach gives a stored snapshot live access to the disk.
func Attach(s *rule.Snapshot) {
	s.Exists = func(p string) int {
		st, err := os.Stat(p)
		if err != nil {
			return rule.None
		}
		if st.IsDir() {
			return rule.Dir
		}
		return rule.Reg
	}
	s.Read = func(p string) (string, bool) {
		b, err := os.ReadFile(p)
		return string(b), err == nil
	}
}

func (r *Reader) repo(s *rule.Snapshot, root string) {
	for _, have := range s.Repos {
		if have == root {
			return
		}
	}
	s.Repos = append(s.Repos, root)
	if b, err := os.ReadFile(filepath.Join(root, ".gitmodules")); err == nil {
		for _, l := range lines(b) {
			if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == "path" {
				if sub := filepath.Join(root, strings.TrimSpace(v)); exists(filepath.Join(sub, ".git")) {
					r.repo(s, sub)
				}
			}
		}
	}
	type pending struct {
		path string
		file rule.File
	}
	var dirty []pending
	rec := strings.Split(string(r.git(root, nil, "status", "--porcelain=v2", "-z", "--untracked-files=all", "--ignored=matching", "--no-renames")), "\x00")
	for _, e := range rec {
		if len(e) < 3 {
			continue
		}
		switch e[0] {
		case '1', 'u':
			n := 9
			if e[0] == 'u' {
				n = 11
			}
			f := strings.SplitN(e, " ", n)
			if f[2][0] == 'S' {
				continue
			}
			file := rule.File{Tracked: true, Repo: root, Head: f[6], Index: f[7]}
			if e[0] == 'u' {
				file.Head, file.Index = f[8], ""
			}
			if strings.Trim(file.Head, "0") == "" {
				file.Head = ""
			}
			if strings.Trim(file.Index, "0") == "" {
				file.Index = ""
			}
			dirty = append(dirty, pending{filepath.Join(root, f[n-1]), file})
		case '?', '!':
			p := filepath.Join(root, e[2:])
			file := rule.File{Repo: root, Ignored: e[0] == '!'}
			if strings.HasSuffix(e, "/") {
				if exists(filepath.Join(p, ".git")) {
					r.repo(s, p)
				} else if !r.disposable(p) {
					r.walk(s, p, file)
				}
				continue
			}
			dirty = append(dirty, pending{p, file})
		}
	}
	var want []string
	for _, d := range dirty {
		if d.file.Head != "" && !r.fresh(d.path, d.file.Head) {
			want = append(want, d.file.Head)
		}
	}
	base := r.blobs(root, want)
	for _, d := range dirty {
		r.file(s, d.path, d.file, base[d.file.Head])
	}
}

func (r *Reader) blobs(root string, ids []string) map[string]string {
	out := map[string]string{}
	if len(ids) == 0 {
		return out
	}
	rd := bufio.NewReader(bytes.NewReader(r.git(root, []byte(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch")))
	for {
		head, err := rd.ReadString('\n')
		if err != nil {
			return out
		}
		f := strings.Fields(head)
		if len(f) < 3 {
			continue
		}
		n, _ := strconv.Atoi(f[2])
		buf := make([]byte, n+1)
		if _, err := io.ReadFull(rd, buf); err != nil {
			return out
		}
		out[f[0]] = string(buf[:n])
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func (r *Reader) disposable(p string) bool {
	for _, d := range r.Disposable {
		q := filepath.Join(r.Root, d)
		if p == q || strings.HasPrefix(p, q+"/") {
			return true
		}
	}
	return false
}

func (r *Reader) walk(s *rule.Snapshot, dir string, like rule.File) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || r.disposable(p) {
				return filepath.SkipDir
			}
			return nil
		}
		r.file(s, p, like, "")
		return nil
	})
}

func (r *Reader) fresh(p, head string) bool {
	st, err := os.Lstat(p)
	c, ok := r.Cache[p]
	// A file changed in the last moments may change again within the clock's resolution.
	return err == nil && ok && c.Size == st.Size() && c.Mtime == st.ModTime().UnixNano() && c.Head == head &&
		time.Since(st.ModTime()) > 20*time.Millisecond
}

func (r *Reader) file(s *rule.Snapshot, p string, f rule.File, base string) {
	st, err := os.Lstat(p)
	if err != nil {
		s.Files[p] = f // deleted
		return
	}
	if r.fresh(p, f.Head) {
		c := r.Cache[p].File
		f.Hash, f.Empty, f.Lines, f.Added = c.Hash, c.Empty, c.Lines, c.Added
		s.Files[p] = f
		return
	}
	var b []byte
	if st.Mode()&fs.ModeSymlink != 0 {
		t, _ := os.Readlink(p)
		b = []byte(t)
	} else if st.Mode().IsRegular() {
		b, _ = os.ReadFile(p)
	} else {
		return
	}
	r.Hashed++
	if len(b) > maxLines || f.Ignored && len(b) > 1<<16 || bytes.IndexByte(b, 0) >= 0 {
		f.Hash, f.Empty = rule.Hash(string(b)), len(b) == 0
	} else {
		f = rule.NewFile(f, string(b), base)
	}
	r.Cache[p] = cached{st.Size(), st.ModTime().UnixNano(), f.Head, f}
	s.Files[p] = f
}

// EditResult turns a direct edit tool call into its result, read against the disk.
func EditResult(root, tool string, in map[string]any) ([]rule.FileEdit, error) {
	str := func(k string) string { v, _ := in[k].(string); return v }
	abs := func(p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(root, p)
		}
		return filepath.Clean(p)
	}
	switch tool {
	case "Write":
		return []rule.FileEdit{{Path: abs(str("file_path")), After: str("content")}}, nil
	case "Edit":
		p := abs(str("file_path"))
		b, err := os.ReadFile(p)
		n := 1
		if all, _ := in["replace_all"].(bool); all {
			n = -1
		}
		t := string(b)
		if !strings.Contains(t, str("old_string")) {
			return nil, fmt.Errorf("old text not found in %s", p)
		}
		return []rule.FileEdit{{Path: p, After: strings.Replace(t, str("old_string"), str("new_string"), n)}}, err
	case "apply_patch":
		return patch(str("command"), abs)
	}
	return nil, nil
}

func patch(text string, abs func(string) string) ([]rule.FileEdit, error) {
	var out []rule.FileEdit
	var cur *rule.FileEdit
	var old, neu []string
	flush := func() error {
		if cur != nil && len(old)+len(neu) > 0 {
			o := strings.Join(old, "\n") + "\n"
			if !strings.Contains(cur.After, o) {
				return fmt.Errorf("hunk not found in %s", cur.Path)
			}
			cur.After = strings.Replace(cur.After, o, strings.Join(append(neu, ""), "\n"), 1)
		}
		old, neu = nil, nil
		return nil
	}
	for _, l := range strings.Split(text, "\n") {
		if p, ok := strings.CutPrefix(l, "*** Delete File: "); ok {
			out = append(out, rule.FileEdit{Path: abs(p), Delete: true})
			cur = nil
		} else if p, ok := strings.CutPrefix(l, "*** Update File: "); ok {
			if err := flush(); err != nil {
				return nil, err
			}
			b, err := os.ReadFile(abs(p))
			if err != nil {
				return nil, err
			}
			out = append(out, rule.FileEdit{Path: abs(p), After: string(b)})
			cur = &out[len(out)-1]
		} else if strings.HasPrefix(l, "@@") || strings.HasPrefix(l, "*** End") {
			if err := flush(); err != nil {
				return nil, err
			}
		} else if cur != nil && l != "" {
			if l[0] != '+' {
				old = append(old, l[1:])
			}
			if l[0] != '-' {
				neu = append(neu, l[1:])
			}
		}
	}
	return out, nil
}

// Apply writes the result of an edit.
func Apply(edits []rule.FileEdit) error {
	for _, e := range edits {
		if e.Delete {
			if err := os.Remove(e.Path); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(e.Path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(e.Path, []byte(e.After), 0o644); err != nil {
			return err
		}
	}
	return nil
}
