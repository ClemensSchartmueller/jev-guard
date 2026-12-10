package evaluator

import "testing"

// BenchmarkReadTrustedSystemRoots times one uncached load of the trusted system
// roots, the work the first HTTPS dial of each hook process pays for.
// scripts/hook-latency/run.sh runs it with -benchtime=1x -count=N so each
// result line is a single load.
func BenchmarkReadTrustedSystemRoots(b *testing.B) {
	for i := 0; i < b.N; i++ {
		readTrustedSystemRoots()
	}
}
