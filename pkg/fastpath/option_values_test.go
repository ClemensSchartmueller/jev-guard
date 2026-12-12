package fastpath

import "testing"

func TestValueOptionKinds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		option valueOption
		accept []string
		reject []string
	}{
		{"uint", valueOption{name: "-n", kind: valueUint}, []string{"0", "5", "0042"}, []string{"", "+5", "-5", "5x", "1K", " 5", "5,6"}},
		{"int", valueOption{name: "-n", kind: valueInt}, []string{"5", "+5", "-5"}, []string{"", "+", "-", "+-5", "--5", "5x"}},
		{"enum", valueOption{name: "--word-diff", kind: valueEnum, enum: []string{"plain", "color"}}, []string{"plain", "color"}, []string{"", "Plain", "porcelain", "plain,color"}},
		{"safe string", valueOption{name: "-d", kind: valueSafeString}, []string{"x", "a.b", "src/main.go", "1:2", "a+b"}, []string{
			"", "-x", "a b", "a\tb", "a,b", "1,--compress-program,sh", "a=b", "a'b", `a"b`, "a`b", `a\b`, "$x", "a&b", "a|b",
			"a;b", "a<b", "a>b", "(a)", "{a}", "[a]", "a*", "a?", "!a", "a^", "%a%", "@a", "#a", "~a", "é", "a\x7f", "a]b", "a[b", "a}b", "a{b", "a)b", "a(b",
		}},
		{"line range", valueOption{name: "-L", kind: valueLineRange}, []string{"10,20", "1,1"}, []string{"", "10", "10,", ",20", "10,20,30", "+1,2", "1,-2", "a,b"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, value := range tt.accept {
				if !tt.option.accepts(value) {
					t.Errorf("accepts(%q) = false, want true", value)
				}
			}
			for _, value := range tt.reject {
				if tt.option.accepts(value) {
					t.Errorf("accepts(%q) = true, want false", value)
				}
			}
		})
	}
}

func TestValueOptionForms(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		option valueOption
		words  []string
		want   int
	}{
		{"short attached", valueOption{name: "-n", kind: valueUint}, []string{"-n5"}, 1},
		{"short separate", valueOption{name: "-n", kind: valueUint}, []string{"-n", "5"}, 2},
		{"short equals", valueOption{name: "-n", kind: valueUint}, []string{"-n=5"}, 0},
		{"short missing value", valueOption{name: "-n", kind: valueUint}, []string{"-n"}, 0},
		{"short bad separate value", valueOption{name: "-n", kind: valueUint}, []string{"-n", "x"}, 0},
		{"long equals", valueOption{name: "--lines", kind: valueUint}, []string{"--lines=5"}, 1},
		{"long separate", valueOption{name: "--lines", kind: valueUint}, []string{"--lines", "5"}, 2},
		{"long attached", valueOption{name: "--lines", kind: valueUint}, []string{"--lines5"}, 0},
		{"long empty equals", valueOption{name: "--lines", kind: valueUint}, []string{"--lines="}, 0},
		{"attached only: attached", valueOption{name: "-U", kind: valueUint, forms: formAttached}, []string{"-U3"}, 1},
		{"attached only: separate", valueOption{name: "-U", kind: valueUint, forms: formAttached}, []string{"-U", "3"}, 0},
		{"equals only: equals", valueOption{name: "--word-diff", kind: valueEnum, enum: []string{"plain"}, forms: formEquals}, []string{"--word-diff=plain"}, 1},
		{"equals only: separate", valueOption{name: "--word-diff", kind: valueEnum, enum: []string{"plain"}, forms: formEquals}, []string{"--word-diff", "plain"}, 0},
		{"short with equals form", valueOption{name: "-n", kind: valueUint, forms: formEquals | formSeparate}, []string{"-n=5"}, 1},
		{"short with equals form: attached", valueOption{name: "-n", kind: valueUint, forms: formEquals | formSeparate}, []string{"-n5"}, 0},
		{"other option", valueOption{name: "-n", kind: valueUint}, []string{"-c5"}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.option.words(tt.words, 0); got != tt.want {
				t.Errorf("words(%q) = %d, want %d", tt.words, got, tt.want)
			}
		})
	}
}
