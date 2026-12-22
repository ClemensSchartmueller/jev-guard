// Package rule is PROTOTYPE code for issue #232. It is pure: it reads a Snapshot and a
// Ledger and returns a verdict. It never touches the disk, so the demo page runs the same code.
package rule

import (
	"path"
	"regexp"
	"strings"

	"jev-guard/internal/shell"
)

// Kind says what an operation does to a path.
type Kind string

const (
	Remove    Kind = "delete"
	Overwrite Kind = "overwrite"
	InPlace   Kind = "edit in place" // result not known before it runs
	Restore   Kind = "revert"        // Git puts a committed version back over tracked files
	Clean     Kind = "git clean"
	DropIndex Kind = "drop staged version"
	DropStash Kind = "drop stash"
	Touch     Kind = "write" // names a file it writes without destroying content: append, format, move target
)

// Effect is one recognised operation of a command.
type Effect struct {
	Kind     Kind
	Paths    []string // absolute, may hold globs; nil with Unknown
	Unknown  bool     // the target cannot be read from the command
	Name     string   // find -name filter
	Exclude  []string // git clean -e
	Repo     string   // Git effects stay inside this repository
	Ignored  bool     // git clean -x
	OnlyIgn  bool     // git clean -X
	Source   bool     // git checkout <tree> -- path also overwrites untracked files
	CopyFrom string   // folder copied over Paths[0]: only files that exist in both are hit
	Text     string   // the words that caused it
}

// Parsed is what the rule could read from a command.
type Parsed struct {
	Effects []Effect
	Opaque  []string // programs whose effect on files cannot be read
}

type parser struct {
	snap   *Snapshot
	inside bool // look into shell scripts, npm scripts and Makefiles
	out    Parsed
	cwd    string // "" = unknown
	stack  []string
	vars   map[string][]string
	depth  int
	saved  bool // an earlier part of this command stashed or committed everything tracked
	stash  bool
	added  bool
}

const (
	openMark  = "__uwp_open__"
	closeMark = "__uwp_close__"
	trunMark  = "__uwp_to__"
	appMark   = "__uwp_append__"
	unknown   = "\x01unknown"
	outside   = "\x01outside"
)

// ParseShell reads one agent shell command.
func ParseShell(snap *Snapshot, cwd, command string, lookInside bool) Parsed {
	p := &parser{snap: snap, inside: lookInside, cwd: cwd, vars: map[string][]string{"PWD": {cwd}}}
	p.run(command)
	return p.out
}

// mark makes redirects and subshells visible: jev-guard's reader drops redirect targets
// and flattens subshells, and this rule needs both.
func mark(s string) string {
	var b strings.Builder
	var quote byte
	parens := []bool{}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				b.WriteByte(c)
				i++
				b.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			b.WriteByte(c)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '\'', '"', '`':
			quote = c
			b.WriteByte(c)
		case '(':
			sub := i > 0 && strings.IndexByte("$<>=", s[i-1]) >= 0
			parens = append(parens, sub)
			if sub {
				b.WriteByte(c)
			} else {
				b.WriteString(" ; " + openMark + " ; ")
			}
		case ')':
			if len(parens) > 0 && !parens[len(parens)-1] {
				b.WriteString(" ; " + closeMark + " ; ")
			} else {
				b.WriteByte(c)
			}
			if len(parens) > 0 {
				parens = parens[:len(parens)-1]
			}
		case '>':
			mk := trunMark
			j := i + 1
			if j < len(s) && s[j] == '>' {
				mk = appMark
				j++
			} else if j < len(s) && s[j] == '|' {
				j++
			}
			if j < len(s) && s[j] == '(' { // process substitution
				b.WriteByte(c)
				continue
			}
			// Drop a file descriptor or & glued to the operator.
			t := b.String()
			t = strings.TrimSuffix(t, "&")
			k := len(t)
			for k > 0 && t[k-1] >= '0' && t[k-1] <= '9' {
				k--
			}
			if k < len(t) && (k == 0 || t[k-1] == ' ') {
				t = t[:k]
			}
			b.Reset()
			b.WriteString(t)
			if j < len(s) && s[j] == '&' { // >&2, or >&file
				j++
				k := j
				for k < len(s) && (s[k] >= '0' && s[k] <= '9' || s[k] == '-') {
					k++
				}
				if k > j {
					i = k - 1
					continue
				}
			}
			b.WriteString(" " + mk + " ")
			i = j - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var tempDir = regexp.MustCompile(`"?\$\(mktemp[^)]*\)"?`)

func (p *parser) run(text string) {
	if p.depth > 5 {
		p.out.Opaque = append(p.out.Opaque, "nested too deep")
		return
	}
	p.depth++
	defer func() { p.depth-- }()
	var bodies []string
	clean := shell.ReadHeredocBodies(text, func(body string, _ bool, _ string) { bodies = append(bodies, body) })
	clean = tempDir.ReplaceAllString(clean, outside) // a fresh temporary path holds nobody's work
	r := shell.NewReader()
	for _, sub := range shell.CommandSubstitutions(clean) {
		cwd := p.cwd
		p.run(sub)
		p.cwd = cwd
	}
	segs := shell.CommandSegments(r.Lex(mark(clean), shell.LexPOSIXCommands).Words)
	fed := false
	for _, seg := range segs {
		switch seg[0] {
		case openMark:
			p.stack = append(p.stack, p.cwd)
			continue
		case closeMark:
			if n := len(p.stack); n > 0 {
				p.cwd, p.stack = p.stack[n-1], p.stack[:n-1]
			}
			continue
		}
		before := len(p.out.Opaque)
		p.segment(r, seg)
		if w := shell.UnwrapInvocation(strip(seg), r); !fed && len(bodies) > 0 && len(w) > 0 && shell.IsShellProgram(shell.ProgramName(w[0])) && len(operands(w[1:], "")) == 0 {
			fed = true
			p.out.Opaque = p.out.Opaque[:before]
			for _, b := range bodies {
				p.run(b)
			}
		}
	}
}

func strip(seg []string) []string {
	var out []string
	for i := 0; i < len(seg); i++ {
		if seg[i] == trunMark || seg[i] == appMark {
			i++
			continue
		}
		out = append(out, seg[i])
	}
	return out
}

func (p *parser) add(k Kind, words []string, targets ...string) {
	e := Effect{Kind: k, Text: strings.Join(strip(words), " ")}
	for _, t := range targets {
		for _, v := range p.resolve(t) {
			switch v {
			case unknown:
				e.Unknown = true
			case outside:
			default:
				e.Paths = append(e.Paths, v)
			}
		}
	}
	p.push(e)
}

func (p *parser) push(e Effect) {
	if e.Unknown || len(e.Paths) > 0 || e.Kind == DropStash {
		p.out.Effects = append(p.out.Effects, e)
	}
}

var varRef = regexp.MustCompile(`\$(?:\{(\w+|@)\}|(\w+|@))`)

// expand replaces variables whose value is known from this command.
func (p *parser) expand(w string) []string {
	if strings.Contains(w, outside) {
		return []string{outside}
	}
	if strings.Contains(w, unknown) {
		return []string{unknown}
	}
	if strings.Contains(w, "$(") || strings.Contains(w, "`") || strings.HasSuffix(w, "$") {
		return []string{unknown}
	}
	m := varRef.FindStringSubmatchIndex(w)
	if m == nil {
		if strings.Contains(w, "$") {
			return []string{unknown}
		}
		if alts, ok := shell.ExpandBraces(w, 64); ok {
			return alts
		}
		return []string{w}
	}
	name := varRef.FindStringSubmatch(w)
	key := name[1] + name[2]
	vals, ok := p.vars[key]
	if !ok {
		return []string{unknown}
	}
	var out []string
	for _, v := range vals {
		if v == unknown || v == outside {
			out = append(out, v)
			continue
		}
		out = append(out, p.expand(w[:m[0]]+v+w[m[1]:])...)
	}
	return out
}

func (p *parser) resolve(w string) []string {
	if w == "" {
		return nil
	}
	var out []string
	for _, v := range p.expand(w) {
		switch {
		case v == unknown || v == outside:
			out = append(out, v)
		case strings.HasPrefix(v, "~"):
			out = append(out, outside)
		case strings.HasPrefix(v, "/"):
			out = append(out, path.Clean(v))
		case p.cwd == outside:
			out = append(out, outside)
		case p.cwd == "":
			out = append(out, unknown)
		default:
			out = append(out, path.Join(p.cwd, v))
		}
	}
	return out
}

// operands returns the words that are not options. values lists options that take a value.
func operands(args []string, values string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i+1:]...)
		}
		if len(a) > 1 && a[0] == '-' {
			if strings.Contains(" "+values+" ", " "+a+" ") {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func has(args []string, flags ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, f := range flags {
			if a == f || strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"=") {
				return true
			}
			// Short flags may be bundled: -rf, -fdx.
			if len(f) == 2 && len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.Contains(a[1:], f[1:]) {
				return true
			}
		}
	}
	return false
}

var assign = regexp.MustCompile(`^(\w+)=(.*)$`)

func (p *parser) segment(r *shell.Reader, seg []string) {
	// Redirects.
	for i := 0; i+1 < len(seg); i++ {
		if seg[i] == trunMark && !strings.HasPrefix(seg[i+1], "/dev/") {
			p.add(Overwrite, append(strip(seg), ">", seg[i+1]), seg[i+1])
		}
		if seg[i] == appMark {
			p.add(Touch, seg, seg[i+1])
		}
	}
	words := strip(seg)
	for len(words) > 0 && (words[0] == "do" || words[0] == "then" || words[0] == "else" || words[0] == "{" || words[0] == "!") {
		words = words[1:]
	}
	if len(words) == 0 {
		return
	}
	// Variables set in the command itself.
	if words[0] == "export" || words[0] == "local" {
		words = words[1:]
	}
	all := len(words) > 0
	for _, w := range words {
		all = all && assign.MatchString(w)
	}
	if all {
		for _, w := range words {
			m := assign.FindStringSubmatch(w)
			p.vars[m[1]] = p.expand(m[2])
		}
		return
	}
	if words[0] == "for" && len(words) > 3 && words[2] == "in" {
		var vals []string
		for _, w := range words[3:] {
			vals = append(vals, p.expand(w)...)
		}
		p.vars[words[1]] = vals
		return
	}
	if words[0] == "find" {
		p.find(r, words)
		return
	}
	xargs := false
	for i, w := range words {
		if shell.ProgramName(w) == "xargs" {
			xargs = true
		}
		if i > 3 {
			break
		}
	}
	if payloads := shell.InvocationPayloads(r, words); len(payloads) > 0 {
		for _, pl := range payloads {
			p.run(pl)
		}
		return
	}
	w := shell.UnwrapInvocation(words, r)
	if len(w) == 0 {
		return
	}
	if xargs {
		w = append(append([]string{}, w...), unknown)
	}
	p.program(w)
}

func (p *parser) find(r *shell.Reader, words []string) {
	var starts []string
	i := 1
	for ; i < len(words) && !strings.HasPrefix(words[i], "-") && words[i] != "(" && words[i] != "!"; i++ {
		starts = append(starts, words[i])
	}
	if len(starts) == 0 {
		starts = []string{"."}
	}
	name, names := "", 0
	for j := i; j+1 < len(words); j++ {
		if words[j] == "-name" || words[j] == "-iname" {
			if words[j-1] != "-not" && words[j-1] != "!" {
				name = words[j+1]
				names++
			}
		}
	}
	if names != 1 || has(words, "-o") {
		name = ""
	}
	kind := Kind("")
	for j, w := range words {
		if w == "-delete" {
			kind = Remove
		}
		if (w == "-exec" || w == "-execdir") && j+1 < len(words) {
			sub := &parser{snap: p.snap, inside: p.inside, cwd: p.cwd, vars: p.vars, depth: p.depth}
			inner := append([]string{}, words[j+1:]...)
			for k := range inner {
				if inner[k] == "{}" {
					inner[k] = unknown
				}
			}
			sub.segment(r, inner)
			for _, e := range sub.out.Effects {
				if e.Unknown {
					kind = e.Kind
				} else {
					p.push(e)
				}
			}
		}
	}
	if kind != "" {
		e := Effect{Kind: kind, Name: name, Text: strings.Join(words, " ")}
		for _, s := range starts {
			for _, v := range p.resolve(s) {
				if v == unknown {
					e.Unknown = true
				} else if v != outside {
					e.Paths = append(e.Paths, v)
				}
			}
		}
		p.push(e)
	}
}

var quiet = map[string]bool{}

func init() {
	// Programs that do not change working-tree files on their own.
	for _, n := range strings.Fields("echo printf cat ls head tail grep rg egrep fgrep wc true false test [ [[ pwd cut tr uniq diff cmp stat file which command type sleep date env export set mkdir rmdir chmod chown read done fi esac case in if while until for jq basename dirname realpath readlink seq mktemp kill wait ps du df tree less more column nl od xxd md5sum sha256sum node-v exit return shift unset trap ulimit umask alias : id whoami uname hostname") {
		quiet[n] = true
	}
}

func (p *parser) program(w []string) {
	name, args := shell.ProgramName(w[0]), w[1:]
	switch name {
	case "npx", "bunx", "pnpx", "uvx":
		if o := operands(args, "-p --package"); len(o) > 0 {
			for i, a := range args {
				if a == o[0] {
					p.program(args[i:])
					return
				}
			}
		}
	case "cd", "pushd":
		o := operands(args, "")
		if len(o) == 0 {
			p.cwd = outside
			return
		}
		v := p.resolve(o[0])
		if len(v) != 1 || v[0] == unknown {
			p.cwd = ""
		} else {
			p.cwd = v[0]
		}
		return
	case "git":
		p.git(args, w)
		return
	case "rm", "unlink", "rimraf", "shred", "trash":
		p.add(Remove, w, operands(args, "-n --iterations -s --size")...)
		return
	case "truncate":
		p.add(Overwrite, w, operands(args, "-s --size -r --reference")...)
		return
	case "tee":
		k := Overwrite
		if has(args, "-a", "--append") {
			k = Touch
		}
		p.add(k, w, operands(args, "")...)
		return
	case "touch":
		p.add(Touch, w, operands(args, "-d -t -r")...)
		return
	case "dd":
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "of="); ok && !strings.HasPrefix(f, "/dev/") {
				p.add(Overwrite, w, f)
			}
		}
		return
	case "mv", "cp", "install", "ln":
		p.copy(name, args, w)
		return
	case "rsync":
		o := operands(args, "-e --exclude --include")
		if len(o) < 2 {
			return
		}
		dst := o[len(o)-1]
		if has(args, "--delete") || strings.Contains(o[0], ":") {
			p.add(Remove, w, dst)
		}
		for _, s := range o[:len(o)-1] {
			d := dst
			if !strings.HasSuffix(s, "/") {
				d = path.Join(dst, path.Base(s))
			}
			p.copyDir(w, s, d)
		}
		return
	case "sort":
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				p.add(Overwrite, w, args[i+1])
			} else if f, ok := strings.CutPrefix(a, "--output="); ok {
				p.add(Overwrite, w, f)
			}
		}
		return
	case "curl", "wget":
		for i, a := range args {
			if (name == "curl" && (a == "-o" || a == "--output") || name == "wget" && a == "-O") && i+1 < len(args) {
				p.add(Overwrite, w, args[i+1])
			}
		}
		return
	case "sed", "perl", "awk", "gawk":
		p.inplace(name, args, w)
		return
	case "gofmt", "goimports", "prettier", "black", "ruff", "rustfmt", "eslint", "clang-format":
		if name == "black" || name == "rustfmt" || name == "ruff" && len(args) > 0 && args[0] == "format" ||
			has(args, "-w", "--write", "--fix", "-i") {
			p.add(Touch, w, operands(args, "-r -d")...)
		}
		return
	case "cargo":
		if len(args) > 0 && args[0] == "clean" {
			p.add(Remove, w, "target")
			return
		}
	case "npm", "pnpm", "yarn", "bun":
		p.npm(args, w)
		return
	case "make", "gmake":
		p.make(args, w)
		return
	case ".", "source":
		if len(args) > 0 {
			p.script(args[0], args[1:], w, true)
		}
		return
	}
	if shell.IsShellProgram(name) {
		if o := operands(args, "-o -O"); len(o) > 0 {
			p.script(o[0], o[1:], w, false)
		} else {
			p.opaque(w)
		}
		return
	}
	if strings.Contains(w[0], "/") {
		p.script(w[0], args, w, false)
		return
	}
	if !quiet[name] {
		p.opaque(w)
	}
}

func (p *parser) opaque(w []string) { p.out.Opaque = append(p.out.Opaque, strings.Join(w, " ")) }

func (p *parser) copy(name string, args, w []string) {
	if has(args, "-n", "--no-clobber") {
		return
	}
	if name == "ln" && !has(args, "-f", "--force") {
		return
	}
	o := operands(args, "-t -m -o -g -S --target-directory")
	dst, dir := "", false
	for i, a := range args {
		if a == "-t" && i+1 < len(args) {
			dst, dir = args[i+1], true
		}
		if d, ok := strings.CutPrefix(a, "--target-directory="); ok {
			dst, dir = d, true
		}
	}
	if dst == "" {
		if len(o) < 2 {
			return
		}
		dst, o = o[len(o)-1], o[:len(o)-1]
	}
	if dst == "/dev/null" && name == "mv" {
		p.add(Remove, w, o...)
		return
	}
	for _, v := range p.resolve(dst) {
		if v != unknown && v != outside && p.snap.Exists(v) == Dir || strings.HasSuffix(dst, "/") || len(o) > 1 {
			dir = true
		}
	}
	for _, s := range o {
		for _, sv := range p.resolve(s) {
			t := dst
			if dir {
				if sv == unknown {
					p.add(Overwrite, w, unknown)
					continue
				}
				t = path.Join(dst, path.Base(s))
				if sv != outside {
					t = path.Join(dst, path.Base(sv))
				}
			}
			if sv != unknown && sv != outside && p.snap.Exists(sv) == Dir {
				p.copyDir(w, sv, t)
				continue
			}
			p.add(Overwrite, w, t)
		}
	}
}

func (p *parser) copyDir(w []string, src, dst string) {
	s, d := p.resolve(src), p.resolve(dst)
	if len(s) == 1 && len(d) == 1 && d[0] != unknown && d[0] != outside && s[0] != unknown && s[0] != outside {
		p.push(Effect{Kind: Overwrite, Paths: d, CopyFrom: s[0], Text: strings.Join(w, " ")})
	}
}

func (p *parser) inplace(name string, args, w []string) {
	on, script := false, false
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case name != "sed" && name != "perl":
			if a == "-i" && i+1 < len(args) && args[i+1] == "inplace" {
				on = true
				i++
			} else if a == "-v" || a == "-F" {
				i++
			} else if a[0] != '-' || len(a) == 1 {
				if script {
					files = append(files, a)
				}
				script = true
			}
		case a == "--in-place" || strings.HasPrefix(a, "--in-place="):
			on = true
		case a == "--expression" || a == "--file":
			script = true
			i++
		case len(a) > 1 && a[0] == '-' && a[1] != '-':
			for j := 1; j < len(a); j++ {
				if a[j] == 'i' {
					on = true
					// -i.bak: the rest is a suffix. perl -pi -e and -i -pe both occur.
					if name == "sed" || j+1 < len(a) && a[j+1] == '.' {
						break
					}
				}
				if a[j] == 'e' || a[j] == 'E' && name == "perl" || a[j] == 'f' && name == "sed" {
					script = true
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		case a != "" && a[0] == '-':
		default:
			if script {
				files = append(files, a)
			}
			script = true
		}
	}
	if on {
		p.add(InPlace, w, files...)
	}
}

func (p *parser) script(file string, args, w []string, sourced bool) {
	if p.inside {
		for _, v := range p.resolve(file) {
			if v == unknown || v == outside {
				continue
			}
			text, ok := p.snap.Read(v)
			shebang := strings.HasPrefix(text, "#!") && strings.Contains(strings.SplitN(text, "\n", 2)[0], "sh")
			if ok && (shebang || strings.HasSuffix(v, ".sh") || !strings.HasPrefix(text, "#!") && shell.IsShellProgram(shell.ProgramName(w[0]))) {
				vars, cwd := p.vars, p.cwd
				inner := map[string][]string{"PWD": {p.cwd}, "@": nil}
				for k, x := range vars {
					if len(k) > 1 {
						inner[k] = x
					}
				}
				for i, a := range args {
					inner[string(rune('1'+i))] = p.expand(a)
					inner["@"] = append(inner["@"], p.expand(a)...)
					if i == 8 {
						break
					}
				}
				p.vars = inner
				p.run(text)
				if !sourced {
					p.vars, p.cwd = vars, cwd
				}
				return
			}
		}
	}
	p.opaque(w)
}

func (p *parser) npm(args, w []string) {
	o := operands(args, "")
	if len(o) == 0 {
		p.opaque(w)
		return
	}
	name := o[0]
	switch name {
	case "ci":
		p.add(Remove, w, "node_modules")
		return
	case "run", "run-script":
		if len(o) < 2 {
			return
		}
		name = o[1]
	case "exec", "dlx":
		if len(o) > 1 {
			p.program(o[1:])
		}
		return
	}
	if p.inside && p.cwd != "" && p.cwd != outside {
		if text, ok := p.snap.Read(path.Join(p.cwd, "package.json")); ok {
			if s := jsonScript(text, name); s != "" {
				cwd := p.cwd
				p.run(s)
				p.cwd = cwd
				return
			}
		}
	}
	p.opaque(w)
}

// jsonScript finds "name": "command" inside the "scripts" object.
func jsonScript(text, name string) string {
	_, rest, ok := strings.Cut(text, `"scripts"`)
	if !ok {
		return ""
	}
	if end := strings.Index(rest, "}"); end > 0 {
		rest = rest[:end]
	}
	m := regexp.MustCompile(`"` + regexp.QuoteMeta(name) + `"\s*:\s*"((?:[^"\\]|\\.)*)"`).FindStringSubmatch(rest)
	if m == nil {
		return ""
	}
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n").Replace(m[1])
}

func (p *parser) make(args, w []string) {
	cwd := p.cwd
	for i, a := range args {
		if a == "-C" && i+1 < len(args) {
			if v := p.resolve(args[i+1]); len(v) == 1 && v[0] != unknown {
				cwd = v[0]
			}
		}
	}
	if !p.inside || cwd == "" || cwd == outside || has(args, "-n", "--dry-run") {
		if !has(args, "-n", "--dry-run") {
			p.opaque(w)
		}
		return
	}
	text, ok := p.snap.Read(path.Join(cwd, "Makefile"))
	if !ok {
		p.opaque(w)
		return
	}
	vars, deps, recipe, first := map[string]string{}, map[string][]string{}, map[string][]string{}, ""
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "\t") {
			recipe[cur] = append(recipe[cur], strings.TrimLeft(line, "\t@- "))
			continue
		}
		if m := regexp.MustCompile(`^(\w+)\s*[:?]?=\s*(.*)$`).FindStringSubmatch(line); m != nil {
			vars[m[1]] = m[2]
			continue
		}
		if m := regexp.MustCompile(`^([\w./-]+)\s*:([^=].*)?$`).FindStringSubmatch(line); m != nil {
			cur = m[1]
			deps[cur] = strings.Fields(m[2])
			if first == "" && cur[0] != '.' {
				first = cur
			}
		}
	}
	targets := operands(args, "-C -f -j")
	if len(targets) == 0 {
		targets = []string{first}
	}
	seen := map[string]bool{}
	var visit func(string)
	visit = func(t string) {
		if seen[t] {
			return
		}
		seen[t] = true
		for _, d := range deps[t] {
			visit(d)
		}
		for _, line := range recipe[t] {
			line = regexp.MustCompile(`\$[({](\w+)[)}]`).ReplaceAllStringFunc(line, func(s string) string {
				if v, ok := vars[s[2:len(s)-1]]; ok {
					return v
				}
				return unknown
			})
			old := p.cwd
			p.cwd = cwd
			p.run(strings.ReplaceAll(line, "$$", "$"))
			p.cwd = old
		}
	}
	for _, t := range targets {
		if !strings.Contains(t, "=") {
			visit(t)
		}
	}
}

var revision = regexp.MustCompile(`^(HEAD|@|[0-9a-f]{7,40}|stash)([~^@].*)?$|^origin/`)

func (p *parser) git(args, w []string) {
	cwd := p.cwd
	defer func() { p.cwd = cwd }()
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-C":
			if len(args) > 1 {
				if v := p.resolve(args[1]); len(v) == 1 && v[0] != unknown {
					p.cwd = v[0]
				} else {
					p.cwd = ""
				}
				args = args[1:]
			}
		case "-c", "--git-dir", "--work-tree":
			if len(args) > 1 {
				args = args[1:]
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return
	}
	sub, a := args[0], args[1:]
	if p.cwd == outside {
		return
	}
	repo := p.snap.RepoOf(p.cwd)
	push := func(e Effect, specs []string) {
		e.Repo, e.Text = repo, strings.Join(w, " ")
		if p.cwd == "" {
			e.Unknown = true
		}
		if specs == nil {
			e.Paths = []string{repo}
		}
		for _, s := range specs {
			if strings.HasPrefix(s, ":/") {
				e.Paths = append(e.Paths, path.Join(repo, s[2:]))
				continue
			}
			for _, v := range p.resolve(s) {
				if v == unknown {
					e.Unknown = true
				} else if v != outside {
					e.Paths = append(e.Paths, v)
				}
			}
		}
		if p.saved && e.Kind == Restore {
			return
		}
		p.push(e)
	}
	split := func(a []string, values string) (ops, paths []string, dashed bool) {
		for i, x := range a {
			if x == "--" {
				return operands(a[:i], values), a[i+1:], true
			}
		}
		return operands(a, values), nil, false
	}
	isRef := func(s string) bool { return s == "-" || revision.MatchString(s) || p.snap.Refs[s] }
	switch sub {
	case "checkout":
		if has(a, "-b", "-B", "--orphan") {
			if has(a, "-f", "--force") {
				push(Effect{Kind: Restore}, nil)
			}
			return
		}
		ops, paths, dashed := split(a, "--pathspec-from-file --conflict")
		src := false
		if !dashed && len(ops) > 0 {
			if isRef(ops[0]) {
				paths, src = ops[1:], true
			} else {
				paths = ops
			}
		} else if dashed {
			src = len(ops) > 0
		}
		if len(paths) > 0 {
			push(Effect{Kind: Restore, Source: src}, paths)
		} else if has(a, "-f", "--force") {
			push(Effect{Kind: Restore}, nil)
		}
	case "switch":
		if has(a, "-f", "--force", "--discard-changes") {
			push(Effect{Kind: Restore}, nil)
		}
	case "restore":
		ops, paths, _ := split(a, "-s --source --pathspec-from-file")
		paths = append(ops, paths...)
		staged := has(a, "-S", "--staged")
		if !staged || has(a, "-W", "--worktree") {
			push(Effect{Kind: Restore, Source: has(a, "-s", "--source")}, paths)
		}
		if staged {
			push(Effect{Kind: DropIndex}, paths)
		}
	case "reset":
		switch {
		case has(a, "--hard", "--merge"):
			push(Effect{Kind: Restore}, nil)
			push(Effect{Kind: DropIndex}, nil)
		case has(a, "--soft", "--keep"):
		default:
			ops, paths, _ := split(a, "")
			if len(ops) > 0 && !isRef(ops[0]) {
				paths = append(paths, ops...)
			}
			if len(paths) == 0 {
				paths = nil
			}
			push(Effect{Kind: DropIndex}, paths)
		}
	case "merge", "rebase", "cherry-pick", "revert", "am":
		if has(a, "--abort") {
			push(Effect{Kind: Restore}, nil)
		}
	case "checkout-index":
		if has(a, "-f", "--force") {
			if has(a, "-a", "--all") {
				push(Effect{Kind: Restore}, nil)
			} else {
				push(Effect{Kind: Restore}, operands(a, ""))
			}
		}
	case "read-tree":
		if has(a, "--reset") && has(a, "-u") {
			push(Effect{Kind: Restore}, nil)
		}
	case "clean":
		if has(a, "-n", "--dry-run") || !has(a, "-f", "--force") {
			return
		}
		e := Effect{Kind: Clean, Ignored: has(a, "-x"), OnlyIgn: has(a, "-X")}
		for i, x := range a {
			if (x == "-e" || x == "--exclude") && i+1 < len(a) {
				e.Exclude = append(e.Exclude, a[i+1])
			} else if v, ok := strings.CutPrefix(x, "--exclude="); ok {
				e.Exclude = append(e.Exclude, v)
			}
		}
		paths := operands(a, "-e --exclude")
		if len(paths) == 0 && p.cwd != "" {
			paths = []string{"."}
		}
		push(e, paths)
	case "rm":
		if !has(a, "--cached") && has(a, "-f", "--force") {
			p.add(Remove, w, operands(a, "")...)
		}
	case "mv":
		if has(a, "-f", "--force") {
			p.copy("mv", a, w)
		}
	case "stash":
		verb := "push"
		if len(a) > 0 && !strings.HasPrefix(a[0], "-") {
			verb = a[0]
		}
		switch verb {
		case "drop", "clear":
			if p.stash {
				p.saved = false
				push(Effect{Kind: Restore}, nil)
			}
			push(Effect{Kind: DropStash}, nil)
		case "push", "save":
			p.saved, p.stash = true, true
		}
	case "add":
		p.added = p.added || has(a, "-A", "--all", "-u") || len(a) > 0 && a[0] == "."
	case "commit":
		p.saved = p.saved || p.added || has(a, "-a", "--all")
	case "worktree":
		if len(a) > 1 && a[0] == "remove" && has(a, "-f", "--force") {
			p.add(Remove, w, operands(a[1:], "")...)
		}
	case "submodule":
		if len(a) > 0 && (a[0] == "update" && has(a, "-f", "--force") || a[0] == "deinit" && has(a, "-f", "--force")) {
			for _, r := range p.snap.Repos {
				if r != repo && within(r, repo) {
					p.push(Effect{Kind: Restore, Repo: r, Paths: []string{r}, Text: strings.Join(w, " ")})
				}
			}
		}
	default:
		if al, ok := p.snap.Aliases[sub]; ok && p.depth < 5 {
			p.depth++
			if sh, ok := strings.CutPrefix(al, "!"); ok {
				p.run(sh)
			} else {
				p.git(append(shell.POSIXWords(al), a...), w)
			}
			p.depth--
		}
	}
}
