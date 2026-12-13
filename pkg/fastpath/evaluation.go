package fastpath

import (
	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
)

// Evaluation shares lexical results and path lookups (including any attached
// boundary.Scope on Paths) among the checks for one tool call. Each check still
// enforces its own budget and shell interpretation.
//
// The package-level helpers (CheckAntiTampering, Filter.Evaluate,
// Filter.SensitiveReason) join an enclosing boundary.BeginEvaluation when one
// is active, or start a fresh isolated boundary.NewScope otherwise. To hold the
// checks for one tool call to a single isolated path-resolution budget without
// using the process-wide BeginEvaluation, construct one Evaluation with
// Paths: &boundary.PathLookups{Scope: boundary.NewScope()} and pass it to
// Evaluation.CheckAntiTampering, Filter.EvaluateWith, and Filter.SensitiveReasonWith.
type Evaluation struct {
	Paths *boundary.PathLookups
	// ProtectedFiles contains configured file paths and their canonical spellings for this call.
	ProtectedFiles []string
	shell.LexCache
	reads map[string]shellRead
}

func newScopedEvaluation() *Evaluation {
	if boundary.HasActiveEvaluation() {
		return &Evaluation{Paths: new(boundary.PathLookups)}
	}
	return &Evaluation{Paths: &boundary.PathLookups{Scope: boundary.NewScope()}}
}

func (e *Evaluation) pathLookups() *boundary.PathLookups {
	if e == nil {
		return nil
	}
	return e.Paths
}

// beginScope ensures path resolutions within this evaluation share one budget.
// When Paths carries an explicit Scope, it is used directly without acquiring
// the process-wide boundary mutex. Otherwise it falls back to boundary.BeginEvaluation.
func (e *Evaluation) beginScope() func() {
	if e != nil && e.Paths != nil && e.Paths.Scope != nil {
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
