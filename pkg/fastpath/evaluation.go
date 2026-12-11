package fastpath

import (
	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
)

// Evaluation shares lexical results, path lookups, and an optional boundary
// resolution scope among the checks for one tool call. Each check still
// enforces its own budget and shell interpretation.
//
// The package-level helpers (CheckAntiTampering, Filter.Evaluate,
// Filter.SensitiveReason) each start a fresh Scope; they do not join an
// enclosing boundary.BeginEvaluation. To hold the checks for one tool call to a
// single path-resolution budget, use one Evaluation for all of them
// (Evaluation.CheckAntiTampering, Filter.EvaluateWith, Filter.SensitiveReasonWith).
type Evaluation struct {
	Scope *boundary.Scope
	Paths *boundary.PathLookups
	shell.LexCache
	reads map[string]shellRead
}

func newScopedEvaluation() *Evaluation {
	scope := boundary.NewScope()
	return &Evaluation{Scope: scope, Paths: &boundary.PathLookups{Scope: scope}}
}

func (e *Evaluation) pathLookups() *boundary.PathLookups {
	if e == nil {
		return nil
	}
	if e.Paths == nil && e.Scope != nil {
		e.Paths = &boundary.PathLookups{Scope: e.Scope}
	} else if e.Paths != nil && e.Paths.Scope == nil && e.Scope != nil {
		e.Paths.Scope = e.Scope
	}
	return e.Paths
}

// beginScope ensures path resolutions within this evaluation share one budget.
// When an explicit Scope is set, it is used directly without acquiring the
// process-wide boundary mutex. Otherwise it falls back to boundary.BeginEvaluation.
func (e *Evaluation) beginScope() func() {
	if e != nil && e.Scope != nil {
		e.pathLookups()
		return func() {}
	}
	return boundary.BeginEvaluation()
}

type shellRead struct {
	words, patterns []string
	incomplete      string
}

func (e *Evaluation) rememberRead(text string, read shellRead) {
	if len(e.reads) >= 16 || len(text) > shell.MaxCommandBytes {
		return
	}
	if e.reads == nil {
		e.reads = make(map[string]shellRead)
	}
	e.reads[text] = read
}

func (e *Evaluation) read(text string) shellRead {
	if read, ok := e.reads[text]; ok {
		return read
	}
	r := e.reader()
	words, patterns := r.Read(text, false)
	read := shellRead{words, patterns, r.Incomplete()}
	e.rememberRead(text, read)
	return read
}

func (e *Evaluation) reader() *shell.Reader {
	r := shell.NewReader()
	r.LexCache = &e.LexCache
	return r
}
