package main

import (
	"strings"
	"testing"
	"time"
)

func TestSummarizeReportsMedianAndNearestRankP90(t *testing.T) {
	var samples []time.Duration
	for _, ms := range []int{7, 1, 10, 3, 5, 9, 2, 8, 4, 6} {
		samples = append(samples, time.Duration(ms)*time.Millisecond)
	}
	got := summarize(samples)
	if got.N != 10 || got.Median != 5500*time.Microsecond || got.P90 != 9*time.Millisecond {
		t.Fatalf("summarize = %+v, want N=10 median=5.5ms p90=9ms", got)
	}
}

func TestSummarizeOddCount(t *testing.T) {
	got := summarize([]time.Duration{3, 1, 2})
	if got.N != 3 || got.Median != 2 || got.P90 != 3 {
		t.Fatalf("summarize = %+v, want N=3 median=2 p90=3", got)
	}
}

func TestClassifyPathFromEvalJSON(t *testing.T) {
	cases := map[string]string{
		`{"decision":"allow","source":"fastpath_trusted","would_send_to_typesafe":false,"fastpath_ran":true,"tampering_denied":false}`:  pathFast,
		`{"decision":"ask","source":"offline","would_send_to_typesafe":true,"fastpath_ran":true,"tampering_denied":false}`:              pathTypeSafe,
		`{"decision":"deny","source":"fastpath_tampering","would_send_to_typesafe":false,"fastpath_ran":false,"tampering_denied":true}`: pathTampering,
	}
	for input, want := range cases {
		got, err := classifyPath([]byte(input))
		if err != nil || got != want {
			t.Errorf("classifyPath(%s) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := classifyPath([]byte(`not json`)); err == nil {
		t.Error("classifyPath accepted invalid JSON")
	}
}

func TestParseBenchSamplesReadsOneSamplePerLine(t *testing.T) {
	output := `goos: linux
goarch: amd64
pkg: jev-guard/pkg/evaluator
BenchmarkReadTrustedSystemRoots-4   	       1	  11300000 ns/op
BenchmarkReadTrustedSystemRoots-4   	       1	   3250500 ns/op	  120 B/op
BenchmarkOther-4   	       1	   99 ns/op
PASS
`
	got := parseBenchSamples([]byte(output), "BenchmarkReadTrustedSystemRoots")
	want := []time.Duration{11300 * time.Microsecond, 3250500 * time.Nanosecond}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("parseBenchSamples = %v, want %v", got, want)
	}
}

func TestAPIKeyFromUserConfigPrefersAPIKeyOverAlias(t *testing.T) {
	cases := map[string]string{
		`{"api_key":"k1","typesafe_api_key":"k2"}`: "k1",
		`{"typesafe_api_key":"k2"}`:                "k2",
		`{"mode":"enforcing"}`:                     "",
		`not json`:                                 "",
	}
	for input, want := range cases {
		if got := apiKeyFromUserConfig([]byte(input)); got != want {
			t.Errorf("apiKeyFromUserConfig(%s) = %q, want %q", input, got, want)
		}
	}
}

func TestCheckTypeSafeAnsweredNeedsJudgmentsAndNoError(t *testing.T) {
	answered := `{"typesafe_ran":true,"typesafe_judgments":{"destructive_potential":0.1},"typesafe_model":"jev-1"}`
	if err := checkTypeSafeAnswered([]byte(answered)); err != nil {
		t.Fatalf("answered call rejected: %v", err)
	}
	for _, failed := range []string{
		`{"typesafe_ran":false}`,
		`{"typesafe_ran":true,"typesafe_error":"HTTP 401"}`,
		`{"typesafe_ran":true}`,
		`not json`,
	} {
		if err := checkTypeSafeAnswered([]byte(failed)); err == nil {
			t.Errorf("checkTypeSafeAnswered(%s) = nil, want an error", failed)
		}
	}
}

func TestCheckTypeSafeAnsweredNeverEchoesTheErrorText(t *testing.T) {
	err := checkTypeSafeAnswered([]byte(`{"typesafe_ran":true,"typesafe_error":"secret-looking detail"}`))
	if err == nil || strings.Contains(err.Error(), "secret-looking") {
		t.Fatalf("error = %v, want a fixed message", err)
	}
}
