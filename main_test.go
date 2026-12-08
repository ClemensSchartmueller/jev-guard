package main

import (
	"os"
	"runtime/debug"
	"testing"
)

func TestConfigureGC(t *testing.T) {
	const defaultLimit = 128 << 20
	const userLimit = 256 << 20
	for _, tc := range []struct {
		name      string
		gcEnv     string
		memoryEnv string
		wantGC    int
		wantLimit int64
	}{
		{name: "both unset", wantGC: -1, wantLimit: defaultLimit},
		{name: "user GC percent", gcEnv: "75", wantGC: 75, wantLimit: defaultLimit},
		{name: "user memory limit", memoryEnv: "256MiB", wantGC: -1, wantLimit: userLimit},
		{name: "both set", gcEnv: "75", memoryEnv: "256MiB", wantGC: 75, wantLimit: userLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for key, value := range map[string]string{"GOGC": tc.gcEnv, "GOMEMLIMIT": tc.memoryEnv} {
				t.Setenv(key, value)
				if value == "" {
					if err := os.Unsetenv(key); err != nil {
						t.Fatal(err)
					}
				}
			}
			// Simulate the runtime settings after it has read the startup environment.
			oldGC := debug.SetGCPercent(75)
			oldLimit := debug.SetMemoryLimit(userLimit)
			t.Cleanup(func() {
				debug.SetGCPercent(oldGC)
				debug.SetMemoryLimit(oldLimit)
			})

			configureGC()

			if got := debug.SetGCPercent(oldGC); got != tc.wantGC {
				t.Errorf("GC percent = %d, want %d", got, tc.wantGC)
			}
			if got := debug.SetMemoryLimit(-1); got != tc.wantLimit {
				t.Errorf("memory limit = %d, want %d", got, tc.wantLimit)
			}
		})
	}
}
