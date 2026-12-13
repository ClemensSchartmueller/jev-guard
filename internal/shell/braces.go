package shell

import "strings"

// ExpandBraces expands {a,b} alternatives the way glob libraries do, including nested ones.
// It reports false when the expansion would exceed limit.
func ExpandBraces(pattern string, limit int) ([]string, bool) {
	if limit < 1 {
		return nil, false
	}
	open, close, commas := findBraceGroup(pattern)
	if open < 0 {
		return []string{pattern}, true
	}
	// Each alternative produces at least one word. Reserve space for its siblings.
	if len(commas) >= limit {
		return nil, false
	}
	prefix, suffix := pattern[:open], pattern[close+1:]
	var out []string
	start := open + 1
	for i, end := range append(commas, close) {
		rest, ok := ExpandBraces(prefix+pattern[start:end]+suffix, limit-len(out)-(len(commas)-i))
		if !ok {
			return nil, false
		}
		out = append(out, rest...)
		if len(out) > limit {
			return nil, false
		}
		start = end + 1
	}
	return out, true
}

// findBraceGroup finds the first unescaped {...} group with a top-level comma and returns
// the positions of its braces and commas, or -1 when there is none.
func findBraceGroup(s string) (int, int, []int) {
	if !strings.ContainsRune(s, ',') {
		return -1, -1, nil
	}
	type group struct {
		depth  int
		commas []int
	}
	var smallStack [16]int
	opens := smallStack[:0]
	var withCommas []group
	open, close := -1, -1
	var commas []int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			opens = append(opens, i)
		case ',':
			depth := len(opens)
			if depth != 0 {
				if n := len(withCommas); n == 0 || withCommas[n-1].depth != depth {
					withCommas = append(withCommas, group{depth: depth})
				}
				last := &withCommas[len(withCommas)-1]
				last.commas = append(last.commas, i)
			}
		case '}':
			depth := len(opens)
			if depth == 0 {
				continue
			}
			if n := len(withCommas); n > 0 && withCommas[n-1].depth == depth {
				// An enclosing group wins if it closes and has its own comma.
				// A nested group can still win when its outer brace never closes.
				if start := opens[depth-1]; open < 0 || start < open {
					open, close, commas = start, i, withCommas[n-1].commas
				}
				withCommas = withCommas[:n-1]
			}
			opens = opens[:depth-1]
			if open >= 0 && len(opens) == 0 {
				return open, close, commas
			}
		}
	}
	return open, close, commas
}
