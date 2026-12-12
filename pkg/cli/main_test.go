package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
)

// jevGuardTestExe is a single copy of the test binary named jev-guard(.exe),
// written once in TestMain before parallel tests fork child processes (avoiding
// Linux ETXTBSY when concurrent tests write and execute binaries).
var jevGuardTestExe string

// TestMain points config loading, the trust registry, project config inspection,
// and the home directory at an empty temp profile so CLI tests never read the real
// ~/.jevguard user config, trust registry, sessions, or agent hook settings.
// testprofile.Run makes config's account-backed loaders panic, and fails the run
// if the real user config or trust registry changed.
func TestMain(m *testing.M) {
	os.Exit(testprofile.Run(m, func(home string) {
		userConfig := filepath.Join(home, ".jevguard", ".jevguard.json")
		registry := filepath.Join(home, ".jevguard", "trusted-project-configs.json")
		loadConfig = func(candidateDirs ...string) *config.Config {
			return config.LoadConfigWithPaths(candidateDirs, userConfig, registry)
		}
		trustRegistryPath = func() string { return registry }
		inspectProjectConfig = func(path string) (*config.ProjectConfigInfo, error) {
			return config.InspectProjectConfigWithRegistry(path, registry)
		}
		userHomeDir = func() (string, error) { return home, nil }

		if os.Getenv(initChildArgs) != "" {
			return
		}
		name := "jev-guard"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		binDir := filepath.Join(home, "test-bin")
		if err := os.MkdirAll(binDir, 0700); err != nil {
			fmt.Fprintf(os.Stderr, "prepare test binary dir: %v\n", err)
			os.Exit(1)
		}
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "locate test binary: %v\n", err)
			os.Exit(1)
		}
		binary, err := os.ReadFile(self)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read test binary: %v\n", err)
			os.Exit(1)
		}
		exe := filepath.Join(binDir, name)
		if err := os.WriteFile(exe, binary, 0700); err != nil {
			fmt.Fprintf(os.Stderr, "write test binary: %v\n", err)
			os.Exit(1)
		}
		jevGuardTestExe = exe
	}))
}
