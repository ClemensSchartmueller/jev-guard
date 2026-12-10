package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Summary holds the statistics reported for one workload.
type Summary struct {
	N      int
	Median time.Duration
	P90    time.Duration
}

// summarize returns the median (mean of the two middle samples for an even
// count) and the nearest-rank 90th percentile of samples.
func summarize(samples []time.Duration) Summary {
	if len(samples) == 0 {
		return Summary{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	n := len(sorted)
	median := sorted[n/2]
	if n%2 == 0 {
		median = (sorted[n/2-1] + sorted[n/2]) / 2
	}
	rank := (9*n + 9) / 10 // ceil(0.9 * n)
	return Summary{N: n, Median: median, P90: sorted[rank-1]}
}

// Paths a hook call can take, as reported by `jev-guard eval --offline --json`.
const (
	pathFast      = "fast path"
	pathTypeSafe  = "TypeSafe"
	pathTampering = "anti-tampering"
	pathOther     = "other local"
)

// classifyPath reads `jev-guard eval --offline --json` output and names the
// path the call takes: decided locally by the fast path, decided by
// anti-tampering, or sent on to TypeSafe.
func classifyPath(evalJSON []byte) (string, error) {
	var result struct {
		WouldSend       bool `json:"would_send_to_typesafe"`
		FastpathRan     bool `json:"fastpath_ran"`
		TamperingDenied bool `json:"tampering_denied"`
	}
	if err := json.Unmarshal(evalJSON, &result); err != nil {
		return "", err
	}
	switch {
	case result.TamperingDenied:
		return pathTampering, nil
	case result.WouldSend:
		return pathTypeSafe, nil
	case result.FastpathRan:
		return pathFast, nil
	default:
		return pathOther, nil
	}
}

// parseBenchSamples returns one ns/op sample per result line of `go test
// -bench` output for the named benchmark. Run with -benchtime=1x -count=N, each
// sample is the time of a single call.
func parseBenchSamples(output []byte, name string) []time.Duration {
	var samples []time.Duration
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "ns/op" {
			continue
		}
		if fields[0] != name && !strings.HasPrefix(fields[0], name+"-") {
			continue
		}
		ns, err := strconv.ParseFloat(fields[2], 64)
		if err != nil {
			continue
		}
		samples = append(samples, time.Duration(ns))
	}
	return samples
}

// apiKeyFromUserConfig returns the TypeSafe API key from a jev-guard user
// config, the way jev-guard reads it: api_key, else its typesafe_api_key alias.
// It returns "" when the config is invalid or has no key.
func apiKeyFromUserConfig(data []byte) string {
	var cfg struct {
		APIKey         string `json:"api_key"`
		TypesafeAPIKey string `json:"typesafe_api_key"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return ""
	}
	if cfg.APIKey != "" {
		return cfg.APIKey
	}
	return cfg.TypesafeAPIKey
}

// checkTypeSafeAnswered reads online `jev-guard eval --json` output and fails
// unless TypeSafe returned judgments without an error, so a rejected key or a
// network failure is not timed as a round trip. Its errors are fixed messages:
// it never repeats the reported error text.
func checkTypeSafeAnswered(evalJSON []byte) error {
	var result struct {
		Ran       bool            `json:"typesafe_ran"`
		Judgments json.RawMessage `json:"typesafe_judgments"`
		Error     string          `json:"typesafe_error"`
	}
	if err := json.Unmarshal(evalJSON, &result); err != nil {
		return errors.New("could not read jev-guard eval output")
	}
	switch {
	case !result.Ran:
		return errors.New("TypeSafe was not called")
	case result.Error != "":
		return errors.New("TypeSafe call failed (check the key with jev-guard doctor)")
	case len(result.Judgments) == 0 || string(result.Judgments) == "null":
		return errors.New("TypeSafe returned no judgments")
	}
	return nil
}
