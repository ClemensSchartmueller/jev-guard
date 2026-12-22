package rule

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"path"
	"sort"
	"strings"
)

// Variant selects how content written through the shell is credited.
type Variant string

const (
	// Plain is the rule as written in issue #230: only direct edit tools are seen writing.
	Plain Variant = "plain"
	// Named also credits a change made while an agent command ran, if the command names that
	// path, or a folder holding it, as something it writes.
	Named Variant = "named"
	// Compare also credits every change found by comparing contents before and after.
	Compare Variant = "compare"
	// Start protects only what was uncommitted when the session began.
	Start Variant = "start"
)

// Variants in order from strictest to loosest.
var Variants = []Variant{Plain, Named, Compare, Start}

const (
	None = iota
	Reg
	Dir
)

// File is one path that is not simply a committed file.
type File struct {
	Hash    string // Git blob id of the content on disk, "" when deleted
	Index   string // staged blob id, "" when untracked
	Head    string // committed blob id, "" when none
	Tracked bool
	Ignored bool
	Empty   bool
	Repo    string
	Lines   map[uint64]int `json:",omitempty"` // nil when too large to compare by line
	Added   map[uint64]int `json:",omitempty"` // Lines minus the committed version's lines
}

// Snapshot is the state of one approved root.
type Snapshot struct {
	Root       string
	Repos      []string // Git roots inside Root, Root included when it is one
	Files      map[string]File
	Refs       map[string]bool
	Aliases    map[string]string
	Stashes    []string
	Disposable []string
	Exists     func(string) int            `json:"-"`
	Read       func(string) (string, bool) `json:"-"`
}

// RepoOf returns the innermost Git root holding p.
func (s *Snapshot) RepoOf(p string) string {
	best := ""
	for _, r := range s.Repos {
		if within(p, r) && len(r) > len(best) {
			best = r
		}
	}
	if best == "" {
		return s.Root
	}
	return best
}

func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func (s *Snapshot) disposable(p string) bool {
	for _, d := range s.Disposable {
		if matches(p, path.Join(s.Root, d)) {
			return true
		}
	}
	return false
}

// matches reports whether pattern names p or a folder above it.
func matches(p, pattern string) bool {
	if within(p, pattern) {
		return true
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return false
	}
	// Whatever a pattern matches starts with its text before the first wildcard.
	if pre := pattern[:strings.IndexAny(pattern, "*?[\\")]; !strings.HasPrefix(p, pre) {
		return false
	}
	for q := p; len(q) > 1; q = path.Dir(q) {
		if ok, _ := path.Match(pattern, q); ok {
			return true
		}
	}
	// ** spans folders; shells without globstar treat it as *, so this only widens.
	if pre, post, ok := strings.Cut(pattern, "**"); ok && strings.HasPrefix(p, pre) {
		ok, _ := path.Match(strings.TrimPrefix(post, "/"), path.Base(p))
		return ok
	}
	return false
}

// Ledger is what one variant remembers about who wrote what.
type Ledger struct {
	Variant    Variant
	Agent      map[string]bool            // contents the agent was seen writing
	Developer  map[string]bool            // contents once counted as the developer's; never credited by comparison
	AgentLines map[string]map[uint64]bool // lines the agent added, per path
	Base       map[string]map[uint64]int  // Start only: paths dirty at the start, with their added lines
	AgentStash map[string]bool
}

// NewLedger starts a session.
func NewLedger(v Variant, start *Snapshot) *Ledger {
	l := &Ledger{v, map[string]bool{}, map[string]bool{}, map[string]map[uint64]bool{}, map[string]map[uint64]int{}, map[string]bool{}}
	for p, f := range start.Files {
		l.Developer[f.Hash] = true
		l.Base[p] = f.Added
	}
	return l
}

// Uncommitted reports whether f holds uncommitted work: content that counts as the developer's.
func (l *Ledger) Uncommitted(s *Snapshot, p string, f File) bool {
	if f.Hash == "" || f.Empty || f.Hash == f.Head || l.Agent[f.Hash] || s.disposable(p) {
		return false
	}
	if l.Variant == Start {
		_, base := l.Base[p]
		return base || l.Developer[f.Hash]
	}
	return true
}

func (l *Ledger) stagedOnly(s *Snapshot, p string, f File) bool {
	if f.Index == "" || f.Index == f.Head || f.Index == f.Hash || l.Agent[f.Index] || s.disposable(p) {
		return false
	}
	return l.Variant != Start || l.Developer[f.Index]
}

// Verdict is the rule's answer for one action.
type Verdict struct {
	Hold    bool
	Reasons []string
	Opaque  []string // allowed, but these programs could not be read
}

func (v *Verdict) hold(format string, a ...any) {
	v.Hold = true
	v.Reasons = append(v.Reasons, fmt.Sprintf(format, a...))
}

func rel(s *Snapshot, p string) string {
	if p == s.Root {
		return "."
	}
	return strings.TrimPrefix(p, s.Root+"/")
}

func sorted(m map[string]File) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Shell decides one shell command.
func (l *Ledger) Shell(s *Snapshot, pr Parsed) Verdict {
	v := Verdict{Opaque: pr.Opaque}
	for _, e := range pr.Effects {
		if e.Kind == Touch {
			continue
		}
		if e.Kind == DropStash {
			for _, id := range s.Stashes {
				if !l.AgentStash[id] {
					v.hold("%q drops a stash that may hold the developer's work", e.Text)
					break
				}
			}
			continue
		}
		var hit []string // sorted below, so reasons come out in a fixed order
		for p, f := range s.Files {
			if !hits(p, e) {
				continue
			}
			if e.Kind == DropIndex {
				if f.Repo == e.Repo && l.stagedOnly(s, p, f) {
					hit = append(hit, p)
				}
				continue
			}
			if !l.Uncommitted(s, p, f) {
				continue
			}
			switch e.Kind {
			case Restore:
				if !f.Tracked && !(e.Source && exact(p, e)) || f.Repo != e.Repo {
					continue
				}
			case Clean:
				if f.Tracked || f.Ignored && !e.Ignored && !e.OnlyIgn || !f.Ignored && e.OnlyIgn || f.Repo != e.Repo || excluded(s, p, e) {
					continue
				}
			default:
				if e.CopyFrom != "" && s.Exists(e.CopyFrom+strings.TrimPrefix(p, e.Paths[0])) == None {
					continue
				}
			}
			hit = append(hit, p)
		}
		sort.Strings(hit)
		for _, p := range hit {
			switch {
			case e.Kind == DropIndex:
				v.hold("%q drops the staged version of %s, which differs from the file", e.Text, rel(s, p))
			case e.Unknown && len(e.Paths) == 0:
				v.hold("%q changes files that cannot be told from the command, and %s holds uncommitted work", e.Text, rel(s, p))
			default:
				v.hold("%q would %s uncommitted work in %s", e.Text, e.Kind, rel(s, p))
			}
		}
	}
	return v
}

func hits(p string, e Effect) bool {
	if e.Name != "" {
		if ok, _ := path.Match(e.Name, path.Base(p)); !ok {
			return false
		}
	}
	if e.Unknown {
		return true
	}
	for _, t := range e.Paths {
		if matches(p, t) {
			return true
		}
	}
	return false
}

func exact(p string, e Effect) bool {
	for _, t := range e.Paths {
		if t == p {
			return true
		}
	}
	return false
}

func excluded(s *Snapshot, p string, e Effect) bool {
	for _, x := range e.Exclude {
		if ok, _ := path.Match(x, path.Base(p)); ok || matches(p, path.Join(s.Root, x)) {
			return true
		}
	}
	return false
}

// FileEdit is a direct edit whose result is known before it runs.
type FileEdit struct {
	Path   string
	After  string
	Delete bool
}

// Edits decides a call to a direct edit tool. Because the result is known, only lines of
// uncommitted work that would disappear count.
func (l *Ledger) Edits(s *Snapshot, edits []FileEdit) Verdict {
	var v Verdict
	for _, e := range edits {
		f, ok := s.Files[e.Path]
		if !ok || !l.Uncommitted(s, e.Path, f) {
			continue
		}
		if e.Delete || f.Lines == nil {
			v.hold("the edit would replace or delete uncommitted work in %s", rel(s, e.Path))
			continue
		}
		if n := missing(l.protected(e.Path, f), CountLines(e.After)); n > 0 {
			v.hold("the edit would remove %d uncommitted line(s) from %s", n, rel(s, e.Path))
		}
	}
	return v
}

// protected returns the lines of f that are neither committed nor the agent's.
func (l *Ledger) protected(p string, f File) map[uint64]int {
	out := map[uint64]int{}
	for h, n := range f.Added {
		if l.AgentLines[p][h] {
			continue
		}
		if l.Variant == Start && l.Base[p] != nil && l.Base[p][h] == 0 {
			continue
		}
		out[h] = n
	}
	return out
}

func missing(want, have map[uint64]int) int {
	n := 0
	for h, c := range want {
		if have[h] < c {
			n += c - have[h]
		}
	}
	return n
}

// ObserveEdits records a finished direct edit.
func (l *Ledger) ObserveEdits(before *Snapshot, edits []FileEdit) {
	l.remember(before)
	for _, e := range edits {
		if e.Delete {
			continue
		}
		f, dirty := before.Files[e.Path]
		if dirty && l.Uncommitted(before, e.Path, f) && missing(l.protected(e.Path, f), CountLines(e.After)) < total(l.protected(e.Path, f)) {
			// Mixed file: only the new lines are the agent's.
			l.creditLines(e.Path, f.Lines, CountLines(e.After))
			continue
		}
		l.Agent[Hash(e.After)] = true
		l.creditLines(e.Path, f.Lines, CountLines(e.After))
	}
}

func total(m map[uint64]int) int {
	n := 0
	for _, c := range m {
		n += c
	}
	return n
}

func (l *Ledger) creditLines(p string, before, after map[uint64]int) {
	if l.AgentLines[p] == nil {
		l.AgentLines[p] = map[uint64]bool{}
	}
	for h, n := range after {
		if n > before[h] {
			l.AgentLines[p][h] = true
		}
	}
}

func (l *Ledger) remember(s *Snapshot) {
	if l.Variant == Start {
		return // fixed at the start
	}
	for p, f := range s.Files {
		if l.Uncommitted(s, p, f) {
			l.Developer[f.Hash] = true
		}
		if l.stagedOnly(s, p, f) {
			l.Developer[f.Index] = true
		}
	}
}

// Observe records what changed while an agent shell command ran and returns the uncommitted
// work that disappeared, whether or not the rule saw it coming.
func (l *Ledger) Observe(before, after *Snapshot, pr Parsed) (lost []string) {
	l.remember(before)
	// A stash made from nothing but the agent's changes is the agent's.
	if len(after.Stashes) > len(before.Stashes) {
		clean := true
		for p, f := range before.Files {
			clean = clean && !(f.Tracked && l.Uncommitted(before, p, f))
		}
		if clean {
			l.AgentStash[after.Stashes[0]] = true
		}
	}
	now := map[string]bool{}
	for _, f := range after.Files {
		now[f.Hash] = true
	}
	for _, p := range sorted(before.Files) {
		f := before.Files[p]
		if !l.Uncommitted(before, p, f) || now[f.Hash] || len(after.Stashes) > len(before.Stashes) {
			continue
		}
		text, ok := after.Read(p)
		if ok && Hash(text) == f.Hash {
			continue // committed meanwhile
		}
		if ok && f.Lines != nil && missing(l.protected(p, f), CountLines(text)) == 0 {
			continue
		}
		lost = append(lost, rel(before, p))
	}
	if l.Variant == Plain || l.Variant == Start {
		return lost
	}
	for p, f := range after.Files {
		b, dirty := before.Files[p]
		if f.Hash == "" || f.Hash == b.Hash || l.Developer[f.Hash] || l.Agent[f.Hash] {
			continue
		}
		if l.Variant == Named && !names(p, pr) {
			continue
		}
		if dirty && l.Uncommitted(before, p, b) {
			if b.Lines != nil && f.Lines != nil {
				l.creditLines(p, b.Lines, f.Lines)
			}
			continue
		}
		l.Agent[f.Hash] = true
		l.creditLines(p, b.Lines, f.Lines)
	}
	return lost
}

func names(p string, pr Parsed) bool {
	for _, e := range pr.Effects {
		switch e.Kind {
		case Touch, Overwrite, InPlace:
			if !e.Unknown && hits(p, e) {
				return true
			}
		}
	}
	return false
}

// Hash is the Git blob id of text.
func Hash(text string) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(text))
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

// CountLines counts non-blank lines, ignoring indentation and trailing space.
func CountLines(text string) map[uint64]int {
	out := map[uint64]int{}
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			h := fnv.New64a()
			h.Write([]byte(line))
			out[h.Sum64()]++
		}
	}
	return out
}

// NewFile fills the content fields of f from the text on disk and the committed text.
func NewFile(f File, text, base string) File {
	f.Hash, f.Empty = Hash(text), strings.TrimSpace(text) == ""
	f.Lines = CountLines(text)
	f.Added = map[uint64]int{}
	b := CountLines(base)
	for h, n := range f.Lines {
		if n > b[h] {
			f.Added[h] = n - b[h]
		}
	}
	return f
}
