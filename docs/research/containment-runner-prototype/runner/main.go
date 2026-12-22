// THROWAWAY PROTOTYPE, not product code. See ../../containment-runner-prototype.md.
//
// usage: runner [--state DIR] [--ask] [--mcp NAME] '<shell text>'
//
// Reads DIR/config.json (or $PROTO_STATE/config.json), limits writes to the approved roots, then execs the shell text.
// The state folder must be outside every approved root, otherwise a contained command could approve its own roots.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

type config struct {
	Roots    []string `json:"roots"`     // folders the developer approved
	GitRoots []string `json:"git_roots"` // folders of the main repository a linked worktree needs
	Scratch  string   `json:"scratch"`   // scoped temporary storage, also an approved root; caches move here
	Profile  string   `json:"profile"`   // macOS: "" or "hardened"
	Nested   string   `json:"nested"`    // macOS: "" refuses inside another sandbox, "trust" keeps the outer one if it is strict enough
	Network  string   `json:"network"`   // macOS: "deny" blocks the network
	Shell    string   `json:"shell"`
	Protect  bool     `json:"protect"`   // macOS: keep client settings and Git hooks inside the roots unchanged
	UserTemp bool     `json:"user_temp"` // macOS: approve the per-user temporary folder too
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "jev-guard: command not started: "+f+"\n", a...)
	os.Exit(126)
}

func main() {
	state, mcp, args := os.Getenv("PROTO_STATE"), "", os.Args[1:]
	for len(args) > 1 {
		switch args[0] {
		case "--state":
			state, args = args[1], args[2:]
			continue
		case "--mcp":
			mcp, args = args[1], args[2:]
			continue
		case "--ask": // only there so a Codex rule can tell these commands apart
			args = args[1:]
			continue
		}
		break
	}
	if len(args) != 1 {
		die("expected one shell text, got %d arguments", len(args))
	}
	var c config
	b, err := os.ReadFile(filepath.Join(state, "config.json"))
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		die("cannot read the approved roots: %v", err)
	}
	real := func(p string) string {
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			die("approved root %s: %v", p, err)
		}
		return r
	}
	roots := []string{}
	for _, r := range append(append([]string{}, c.Roots...), c.GitRoots...) {
		roots = append(roots, real(r))
	}
	if c.Scratch != "" {
		os.MkdirAll(filepath.Join(c.Scratch, "tmp"), 0o700)
		c.Scratch = real(c.Scratch)
		roots = append(roots, c.Scratch)
		scopedCaches(c.Scratch)
	}
	if c.UserTemp && runtime.GOOS == "darwin" { // Apple tools ignore TMPDIR and use this folder, which all your apps share
		b, _ := exec.Command("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR").Output()
		roots = append(roots, real(strings.TrimSpace(string(b))))
	}
	st := real(state)
	for _, r := range roots {
		if r == st || strings.HasPrefix(st, r+"/") {
			die("the state folder is inside approved root %s", r)
		}
	}
	if mcp != "" { // lets a hook check that this server really is contained: named after the client's process id
		os.MkdirAll(filepath.Join(state, "mcp"), 0o700)
		os.WriteFile(filepath.Join(state, "mcp", fmt.Sprintf("%s-%d", mcp, os.Getppid())), []byte(fmt.Sprint(os.Getpid())), 0o600)
	}
	if c.Shell == "" {
		c.Shell = "/bin/bash"
	}
	os.Setenv("PROTO_CONTAINED", "1")
	start(c, roots, []string{c.Shell, "-c", args[0]})
}

func execv(argv []string) { die("exec %s: %v", argv[0], syscall.Exec(argv[0], argv, os.Environ())) }

// scopedCaches points each tool's cache and temporary files at one approved folder.
func scopedCaches(s string) {
	for k, v := range map[string]string{
		"TMPDIR": "tmp", "XDG_CACHE_HOME": "xdg", "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GOTMPDIR": "tmp",
		"npm_config_cache": "npm", "npm_config_store_dir": "pnpm", "PNPM_HOME": "pnpm-home", "XDG_DATA_HOME": "xdg-data", "XDG_STATE_HOME": "xdg-state",
		"BUILDX_CONFIG": "buildx", "YARN_CACHE_FOLDER": "yarn", "YARN_GLOBAL_FOLDER": "yarn-global", "PIP_CACHE_DIR": "pip", "UV_CACHE_DIR": "uv", "CARGO_HOME": "cargo",
	} {
		os.Setenv(k, filepath.Join(s, v))
	}
	// Go can read the developer's own module cache as a download source, so moving it does not mean downloading again.
	if home, err := os.UserHomeDir(); err == nil {
		if p := filepath.Join(home, "go/pkg/mod/cache/download"); exists(p) && os.Getenv("GOPROXY") == "" {
			os.Setenv("GOPROXY", "file://"+p+",https://proxy.golang.org,direct")
		}
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
