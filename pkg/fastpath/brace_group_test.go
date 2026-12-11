package fastpath

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// oldFindBraceGroup is the implementation before the single-pass parser.
func oldFindBraceGroup(s string) (int, int, []int) {
	for open := 0; open < len(s); open++ {
		if s[open] == '\\' {
			open++
			continue
		}
		if s[open] != '{' {
			continue
		}
		depth := 0
		var commas []int
		for i := open; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					if len(commas) > 0 {
						return open, i, commas
					}
					i = len(s)
				}
			case ',':
				if depth == 1 {
					commas = append(commas, i)
				}
			}
		}
	}
	return -1, -1, nil
}

func checkBraceGroupAgainstOld(t *testing.T, pattern string) {
	t.Helper()
	wantOpen, wantClose, wantCommas := oldFindBraceGroup(pattern)
	open, close, commas := findBraceGroup(pattern)
	if open != wantOpen || close != wantClose || !reflect.DeepEqual(commas, wantCommas) {
		t.Fatalf("%q: got (%d, %d, %v), want (%d, %d, %v)", pattern, open, close, commas, wantOpen, wantClose, wantCommas)
	}
}

func TestFindBraceGroupDifferential(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1))
	const alphabet = `{},\ab`
	var pattern [64]byte
	for n := 0; n < 10000; n++ {
		input := pattern[:r.Intn(len(pattern)+1)]
		for i := range input {
			input[i] = alphabet[r.Intn(len(alphabet))]
		}
		checkBraceGroupAgainstOld(t, string(input))
	}
}

func FuzzFindBraceGroup(f *testing.F) {
	for _, seed := range []string{
		"",
		"{a,{b}c}",
		"{a,{b,c}}/{d,e}",
		"{a{b,c}",
		"{a{b,c}}",
		`\{a,b}/{c\,d,e}`,
		`{{a,b\`,
		strings.Repeat("{", 32) + "a,b" + strings.Repeat("}", 32),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, pattern string) {
		// The reference parser can take quadratic time on unmatched braces.
		if len(pattern) > 4096 {
			t.Skip()
		}
		checkBraceGroupAgainstOld(t, pattern)
	})
}
