// Package accountprofile resolves the OS account's home directory, which holds the
// user-owned jev-guard config, trust registry, and runtime session state.
//
// On supported platforms the home comes from the OS account database, independently
// of HOME and JEV_GUARD_HOME. Tests can use ForbidForTesting to catch attempts to
// access the real account profile and SetStateDirForTesting to use temporary state.
package accountprofile

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	forbidden        atomic.Bool
	homeDirOverride  atomic.Pointer[string]
	stateDirOverride atomic.Pointer[string]
)

// StateDirName is the jev-guard directory's name under the account home.
const StateDirName = ".jevguard"

// StateDir returns the jev-guard state directory, <account home>/.jevguard, which
// holds runtime session state. It is the directory set by SetStateDirForTesting
// when one is set. It returns "" if the account home is unavailable. It panics
// after ForbidForTesting unless a test directory is set.
func StateDir() string {
	if dir := stateDirOverride.Load(); dir != nil {
		return *dir
	}
	return stateDirForHome(HomeDir())
}

func stateDirForHome(home string) string {
	if home == "" {
		return ""
	}
	return filepath.Join(home, StateDirName)
}

// SetStateDirForTesting points StateDir at dir, an in-process seam that nothing in
// the environment or on disk can set. An empty dir simulates unavailable state.
// It returns a function that restores the previous directory. The testprofile
// package sets it for each guarded test binary and can override it for one test.
func SetStateDirForTesting(dir string) (restore func()) {
	if dir != "" {
		dir = filepath.Clean(dir)
	}
	prev := stateDirOverride.Swap(&dir)
	return func() { stateDirOverride.Store(prev) }
}

// ForbidForTesting makes HomeDir panic unless a temporary home is set. It is test-only: only
// in-process code can call it, and nothing in the environment or on disk turns it
// on. internal/testprofile calls it for every guarded test binary.
func ForbidForTesting() {
	forbidden.Store(true)
}

// SetHomeDirForTesting lets guarded tests exercise account-backed loaders using a
// temporary home. It returns a function that restores the previous home.
func SetHomeDirForTesting(dir string) (restore func()) {
	if !forbidden.Load() || !filepath.IsAbs(dir) {
		panic("accountprofile: test home requires the profile guard and an absolute path")
	}
	prev := homeDirOverride.Swap(&dir)
	return func() { homeDirOverride.Store(prev) }
}

// HomeDir returns the OS account's home directory, or "" if it is unavailable.
// After ForbidForTesting it returns the temporary home or panics, naming the caller.
func HomeDir() string {
	if forbidden.Load() {
		if dir := homeDirOverride.Load(); dir != nil {
			return *dir
		}
		panic(fmt.Sprintf("accountprofile: %s resolved the real account profile in a test; use an explicit temp user config or trust registry path", caller()))
	}
	return osAccountHome()
}

var osAccountHome = sync.OnceValue(func() string {
	home := accountHome()
	if !filepath.IsAbs(home) {
		return ""
	}
	return home
})

// caller names HomeDir's caller and the function that called it, for example
// "jev-guard/pkg/config.UserConfigPath, called from jev-guard/pkg/config.LoadConfig".
func caller() string {
	pcs := make([]uintptr, 2)
	n := runtime.Callers(3, pcs)
	if n == 0 {
		return "unknown caller"
	}
	frames := runtime.CallersFrames(pcs[:n])
	var names []string
	for {
		frame, more := frames.Next()
		names = append(names, frame.Function)
		if !more {
			break
		}
	}
	return strings.Join(names, ", called from ")
}
