package fastpath

import (
	"jev-guard/internal/shell"
	"jev-guard/pkg/boundary"
)

// Evaluation shares lexical results and path lookups among the checks for one
// tool call. Each check still enforces its own budget and shell interpretation.
type Evaluation struct {
	Paths *boundary.PathLookups
	shell.LexCache
	reads map[string]shellRead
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
