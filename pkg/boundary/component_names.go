package boundary

import "strings"

// TrimComponentSuffixes returns p with the trailing dots and spaces removed from each path
// component, "/" and "\" both separating components, the way Windows reads a file name:
// "settings.json." and "settings.json " name "settings.json" there. "." and ".." are kept.
// It is lexical and applied on every OS, so a name matcher sees what Windows would open.
func TrimComponentSuffixes(p string) string {
	if !strings.ContainsAny(p, ". ") {
		return p
	}
	var b strings.Builder
	start := 0
	for i := 0; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' && p[i] != '\\' {
			continue
		}
		component := p[start:i]
		if component != "." && component != ".." {
			component = strings.TrimRight(component, ". ")
		}
		b.WriteString(component)
		if i < len(p) {
			b.WriteByte(p[i])
		}
		start = i + 1
	}
	return b.String()
}
