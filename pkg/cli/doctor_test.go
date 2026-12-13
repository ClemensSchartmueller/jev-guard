package cli

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"jev-guard/internal/testprofile"
	"jev-guard/pkg/config"
)

func doctorRun(t *testing.T, r *Runner, cfg *config.Config, cwd, home string, offline bool) (string, int) {
	t.Helper()
	return doctorRunReadOnly(t, r, cfg, cwd, home, offline)
}

func doctorConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.UserConfigPath = filepath.Join(t.TempDir(), ".jevguard.json")
	return cfg
}

func TestDoctorNoAPIKeyWarns(t *testing.T) {
	t.Parallel()
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), t.TempDir(), t.TempDir(), true)
	if !strings.Contains(out, "[WARN] API key: not configured") {
		t.Fatalf("expected API key warning, got:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("warnings must not fail, got exit %d", code)
	}
}

func TestDoctorMasksAPIKey(t *testing.T) {
	t.Parallel()
	cfg := doctorConfig(t)
	cfg.APIKey = "sk-supersecret"
	cfg.Sources["api_key"] = "TYPESAFE_API_KEY environment variable"
	out, _ := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if strings.Contains(out, "supersecret") || !strings.Contains(out, "sk-***") {
		t.Fatalf("key not masked correctly:\n%s", out)
	}
}

func TestDoctorDetectsHooks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	home := t.TempDir()
	exe := filepath.Join(dir, "jev-guard")
	if err := os.WriteFile(exe, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	writeClaudeHooks(t, dir, execHook(exe))
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), dir, home, true)
	if !strings.Contains(out, "[OK]   Hooks (claude): PreToolUse registered in project scope") {
		t.Fatalf("claude hook not detected:\n%s", out)
	}
	if !strings.Contains(out, "[WARN] Hooks (codex)") {
		t.Fatalf("missing codex hook should warn:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("exit %d", code)
	}

	// Missing command target is a failure.
	os.Remove(exe)
	out, code = doctorRun(t, &Runner{}, doctorConfig(t), dir, home, true)
	if code != 1 || !strings.Contains(out, "[FAIL] Hooks (claude)") {
		t.Fatalf("expected failure for missing command, exit %d:\n%s", code, out)
	}
}

func TestDoctorOfflineSkipsNetwork(t *testing.T) {
	t.Parallel()
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	cfg := doctorConfig(t)
	cfg.BaseURL = srv.URL
	out, _ := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if hit || !strings.Contains(out, "Network: skipped") {
		t.Fatalf("offline should skip network (hit=%t):\n%s", hit, out)
	}
}

func TestDoctorNetworkReachable(t *testing.T) {
	t.Parallel()
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		auth = req.Header.Get("Authorization")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	cfg := doctorConfig(t)
	cfg.BaseURL = srv.URL
	cfg.APIKey = "sk-secret"
	out, _ := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), false)
	if !strings.Contains(out, "[OK]   Network: "+srv.URL+" reachable (HTTP 404") {
		t.Fatalf("expected reachable, got:\n%s", out)
	}
	if auth != "" {
		t.Fatalf("API key must not be sent, got %q", auth)
	}
}

func TestDoctorNetworkUnreachableFails(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	cfg := doctorConfig(t)
	cfg.BaseURL = url
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), false)
	if code != 1 || !strings.Contains(out, "[FAIL] Network") {
		t.Fatalf("expected failure, exit %d:\n%s", code, out)
	}
}

// writeClaudeSettings writes Claude Code PreToolUse handlers as shell commands.
func writeClaudeSettings(t *testing.T, dir string, commands ...string) {
	t.Helper()
	var hooks []map[string]interface{}
	for _, c := range commands {
		hooks = append(hooks, map[string]interface{}{"type": "command", "command": c})
	}
	writeClaudeHooks(t, dir, hooks...)
}

// execHook is an exec-form handler that starts exe with no arguments.
func execHook(exe string) map[string]interface{} {
	return map[string]interface{}{"type": "command", "command": exe, "args": []interface{}{}}
}

// writeClaudeHooks writes Claude Code PreToolUse handlers.
func writeClaudeHooks(t *testing.T, dir string, hooks ...map[string]interface{}) {
	t.Helper()
	encoded, err := json.Marshal(map[string]interface{}{"hooks": map[string]interface{}{
		"PreToolUse": []interface{}{map[string]interface{}{"matcher": "Bash", "hooks": hooks}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	data := string(encoded)
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func fakeGuardExe(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "jev-guard")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(exe, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestDoctorIgnoresUnrelatedHook(t *testing.T) {
	t.Parallel()
	cwd := t.TempDir()
	writeClaudeSettings(t, cwd, "prettier-check")
	out, _ := doctorRun(t, &Runner{}, doctorConfig(t), cwd, t.TempDir(), true)
	if strings.Contains(out, "[OK]   Hooks (claude)") || !strings.Contains(out, "[WARN] Hooks (claude): no jev-guard PreToolUse entry") {
		t.Fatalf("unrelated hook must not count as jev-guard:\n%s", out)
	}

	// An unrelated hook listed before the jev-guard hook must be skipped.
	exe := fakeGuardExe(t)
	writeClaudeHooks(t, cwd, map[string]interface{}{"type": "command", "command": "prettier-check"}, execHook(exe))
	out, _ = doctorRun(t, &Runner{}, doctorConfig(t), cwd, t.TempDir(), true)
	if !strings.Contains(out, "[OK]   Hooks (claude): PreToolUse registered in project scope") || !strings.Contains(out, exe) || strings.Contains(out, "prettier-check") {
		t.Fatalf("expected jev-guard hook after unrelated hook:\n%s", out)
	}
}

func TestDoctorDetectsUserScopeHooks(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	exe := fakeGuardExe(t)
	writeClaudeHooks(t, home, execHook(exe))
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), t.TempDir(), home, true)
	if code != 0 || !strings.Contains(out, "[OK]   Hooks (claude): PreToolUse registered in user scope") {
		t.Fatalf("user-scope hook not detected, exit %d:\n%s", code, out)
	}
}

func doctorConfigWithFile(t *testing.T, diagnostics ...string) *config.Config {
	t.Helper()
	cfg := doctorConfig(t)
	if err := os.WriteFile(cfg.UserConfigPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Diagnostics = diagnostics
	return cfg
}

func TestDoctorProjectConfigDiagnosticWarns(t *testing.T) {
	t.Parallel()
	cfg := doctorConfigWithFile(t, "project config at /repo/.jevguard.json is not trusted; built-in defaults and any valid user settings remain active")
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || strings.Contains(out, "[FAIL] User config") || !strings.Contains(out, "[OK]   User config:") ||
		!strings.Contains(out, "[WARN] Project config: project config at /repo/.jevguard.json is not trusted") {
		t.Fatalf("project config diagnostic should warn, exit %d:\n%s", code, out)
	}
}

func TestDoctorUserConfigDiagnosticFails(t *testing.T) {
	t.Parallel()
	cfg := doctorConfigWithFile(t, "user config mode ignored: expected enforcing or audit")
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] User config:") {
		t.Fatalf("user config diagnostic should fail, exit %d:\n%s", code, out)
	}
}

func TestDoctorAuditLogMissingDir(t *testing.T) {
	t.Parallel()
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "logs", "jev", "audit.jsonl")
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	want := "[OK]   Audit log: directory for " + cfg.AuditLogPath + " will be created on first write"
	if runtime.GOOS == "windows" {
		want = "[WARN] Audit log: creation permission unverified"
	}
	if code != 0 || !strings.Contains(out, want) {
		t.Fatalf("missing audit dir should be OK, exit %d:\n%s", code, out)
	}
}

func TestDoctorAuditLogTurnedOffAtLoadFails(t *testing.T) {
	cfg := doctorConfig(t)
	cfg.AuditLogOffReason = `audit_log_path "audit.jsonl" is relative and the user config directory "user" is not absolute`
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log: off; "+cfg.AuditLogOffReason) {
		t.Fatalf("audit log turned off at load should fail with the reason, exit %d:\n%s", code, out)
	}
}

func TestDoctorAuditLogNotDirFails(t *testing.T) {
	t.Parallel()
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(f, "audit.jsonl")
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log:") {
		t.Fatalf("non-directory audit path should fail, exit %d:\n%s", code, out)
	}
}

func TestHookExecutable(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{`'/tmp/it'"'"'s/jev-guard'`, `/tmp/it's/jev-guard`},
		{`'/usr/local/bin/jev-guard' ingest`, `/usr/local/bin/jev-guard`},
		{`"C:\Program Files\jev-guard\jev-guard.exe"`, `C:\Program Files\jev-guard\jev-guard.exe`},
		{`jev-guard ingest`, `jev-guard`},
		{`  jev-guard  `, `jev-guard`},
		{``, ``},
	}
	for _, c := range cases {
		if got := hookExecutable(c.in, "/home/u"); got != c.want {
			t.Errorf("hookExecutable(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHookExecutableExpandsHome(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, home, want string }{
		{`"$HOME/.jevguard/bin/jev-guard"`, "/home/u", `/home/u/.jevguard/bin/jev-guard`},
		{`$HOME/.jevguard/bin/jev-guard ingest`, "/home/u", `/home/u/.jevguard/bin/jev-guard`},
		{`"${HOME}/bin/jev-guard" end-turn`, "/home/u", `/home/u/bin/jev-guard`},
		{`~/.jevguard/bin/jev-guard`, "/home/u", `/home/u/.jevguard/bin/jev-guard`},
		// Quoted forms the shell leaves literal.
		{`'$HOME/bin/jev-guard'`, "/home/u", `$HOME/bin/jev-guard`},
		{`''~/bin/jev-guard`, "/home/u", `~/bin/jev-guard`},
		{`"~/bin/jev-guard"`, "/home/u", `~/bin/jev-guard`},
		{`/opt/~/jev-guard`, "/home/u", `/opt/~/jev-guard`},
		// Not supported: other variables and ~user stay literal.
		{`$HOMEDIR/jev-guard`, "/home/u", `$HOMEDIR/jev-guard`},
		{`~other/jev-guard`, "/home/u", `~other/jev-guard`},
		// An unquoted $HOME the shell would split or glob is not resolvable.
		{`$HOME/bin/jev-guard`, "/home/Jane Doe", ``},
		{`$HOME/bin/jev-guard`, "/home/a*", ``},
		// Quoted or tilde forms are not split.
		{`"$HOME/bin/jev-guard"`, "/home/Jane Doe", `/home/Jane Doe/bin/jev-guard`},
		{`~/bin/jev-guard`, "/home/Jane Doe", `/home/Jane Doe/bin/jev-guard`},
		// The shell rejects an unterminated quote.
		{`"$HOME/bin/jev-guard`, "/home/u", ``},
		{`'/usr/local/bin/jev-guard`, "/home/u", ``},
		// Without a known home directory nothing is expanded.
		{`"$HOME/bin/jev-guard"`, "", `$HOME/bin/jev-guard`},
	}
	for _, c := range cases {
		if got := hookExecutable(c.in, c.home); got != c.want {
			t.Errorf("hookExecutable(%q, %q) = %q, want %q", c.in, c.home, got, c.want)
		}
	}
}

func TestDoctorResolvesHomeRelativeHook(t *testing.T) {
	cwd := t.TempDir()
	home := t.TempDir()
	bin := filepath.Join(home, ".jevguard", "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "jev-guard"), []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	writeClaudeSettings(t, cwd, `"$HOME/.jevguard/bin/jev-guard"`)
	withDoctorPlatform(t, "linux", false, nil)
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), cwd, home, true)
	// It still starts, but only through a shell, so doctor suggests exec form.
	if code != 0 || !strings.Contains(out, "[WARN] Hooks (claude): PreToolUse registered in project scope") || !strings.Contains(out, "as a shell command") {
		t.Fatalf("$HOME hook command not resolved, exit %d:\n%s", code, out)
	}
}

func TestDoctorRejectsNonExecutableAbsoluteHook(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not use Unix execute permissions")
	}
	exe := fakeGuardExe(t)
	if err := os.Chmod(exe, 0600); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	writeClaudeSettings(t, cwd, `"`+exe+`"`)
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), cwd, t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Hooks (claude)") || !strings.Contains(out, "not executable") {
		t.Fatalf("non-executable hook should fail, exit %d:\n%s", code, out)
	}
}

func TestDoctorAntigravityEnabledState(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		t.Run(strconv.FormatBool(enabled), func(t *testing.T) {
			cwd := t.TempDir()
			path := filepath.Join(cwd, ".agents", "hooks.json")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			exe, _ := json.Marshal(fakeGuardExe(t))
			data := `{"jev-guard":{"enabled":` + strconv.FormatBool(enabled) + `,"PreToolUse":[{"hooks":[{"type":"command","command":` + string(exe) + `}]}]}}`
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			out, code := doctorRun(t, &Runner{}, doctorConfig(t), cwd, t.TempDir(), true)
			if enabled {
				if code != 0 || !strings.Contains(out, "[OK]   Hooks (antigravity)") {
					t.Fatalf("enabled integration should pass, exit %d:\n%s", code, out)
				}
			} else if code != 1 || !strings.Contains(out, "[FAIL] Hooks (antigravity)") || !strings.Contains(out, "integration disabled") {
				t.Fatalf("disabled integration should fail, exit %d:\n%s", code, out)
			}
		})
	}
}

func TestDoctorAuditTargetDirectoryFails(t *testing.T) {
	t.Parallel()
	cfg := doctorConfig(t)
	cfg.AuditLogPath = t.TempDir()
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log:") {
		t.Fatalf("directory audit target should fail, exit %d:\n%s", code, out)
	}
}

func TestDoctorAuditTargetReadOnlyFails(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("existing audit data\n"), 0400); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err == nil {
		f.Close()
		t.Skip("current user can write read-only files")
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log:") {
		t.Fatalf("read-only audit target should fail, exit %d:\n%s", code, out)
	}
}

func TestDoctorAuditTargetPreservesContents(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	want := "existing audit data\n"
	if err := os.WriteFile(path, []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	status := "[OK]   Audit log:"
	if runtime.GOOS == "windows" {
		status = "[WARN] Audit log: creation permission unverified" // ACLs are not read on Windows
	}
	if code != 0 || !strings.Contains(out, status) || strings.Contains(out, "[FAIL] Audit log") {
		t.Fatalf("writable audit target should pass, exit %d:\n%s", code, out)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("audit contents changed: %q, %v", got, err)
	}
}

// doctor refuses a symlinked log as the gate's no-follow opener does, and
// leaves its target alone.
func TestDoctorAuditTargetSymlinkFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(victim, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log:") {
		t.Fatalf("symlinked audit target should fail, exit %d:\n%s", code, out)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "original\n" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

// doctor never changes permissions: an existing audit log wider than 0600
// is reported, with what the next audit write does, and left as it is.
func TestDoctorAuditTargetReportsLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte("existing audit data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0664); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	want := "[WARN] Audit log: " + path + " has mode 0664; the next audit write will try to restrict it to 0600. Permission repair is unverified"
	if code != 0 || !strings.Contains(out, want) || !strings.Contains(out, "[OK]   Audit log: directory for") {
		t.Fatalf("expected %q, exit %d:\n%s", want, code, out)
	}
	for p, want := range map[string]os.FileMode{path: 0664, dir: 0755} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s mode = %v (err %v), want %#o", p, info.Mode().Perm(), err, want)
		}
	}
}

// The rotated file and the lock are inspected only with a limit, and loose
// permissions there are reported, not fixed.
func TestDoctorAuditLogReportsLooseRotationSiblings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, p := range []string{path + ".1", path + ".lock"} {
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	for _, p := range []string{path + ".1", path + ".lock"} {
		want := "[WARN] Audit log: " + p + " has mode 0644; the next rotation will try to restrict it to 0600. Permission repair is unverified"
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("expected %q, exit %d:\n%s", want, code, out)
		}
	}
}

func TestDoctorNamesTrustRecordForAnotherSpellingOfThePath(t *testing.T) {
	realRepo, linkRepo := symlinkedProjectAlias(t)
	out, _ := doctorRun(t, &Runner{}, doctorConfig(t), realRepo, t.TempDir(), true)
	for _, want := range []string{
		doctorWarn + " Project config: Registry entry for another spelling of this path: " + filepath.Join(linkRepo, ".jevguard.json"),
		"run `jev-guard config trust " + shellQuoteArg(filepath.Join(realRepo, ".jevguard.json"), runtime.GOOS) + "`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected doctor output to contain %q, got %q", want, out)
		}
	}

	out, _ = doctorRun(t, &Runner{}, doctorConfig(t), linkRepo, t.TempDir(), true)
	if strings.Contains(out, "another spelling") {
		t.Errorf("doctor must not report an alias for the exact approved path, got %q", out)
	}
	// The exact approved path is trusted through a record without canonical, so doctor
	// suggests the stronger binding.
	if !strings.Contains(out, doctorWarn+" Project config: Trusted through a registry entry without \"canonical\": true") {
		t.Errorf("expected doctor to note the legacy exact-path record, got %q", out)
	}
}

func TestDoctorDoesNotFlagCanonicalTrustRecord(t *testing.T) {
	realRepo, linkRepo := symlinkedProjectAlias(t)
	info, err := inspectProjectConfig(linkRepo)
	if err != nil {
		t.Fatal(err)
	}
	record, note := proposeTrustRecord(info)
	if !record.Canonical {
		t.Fatalf("expected a canonical proposal, got %+v (%s)", record, note)
	}
	writeTrustRegistry(t, record)
	for _, dir := range []string{realRepo, linkRepo} {
		out, _ := doctorRun(t, &Runner{}, doctorConfig(t), dir, t.TempDir(), true)
		if strings.Contains(out, "without \"canonical\"") || strings.Contains(out, "another spelling") {
			t.Errorf("doctor in %s must not flag a canonical record, got %q", dir, out)
		}
	}
}

func TestShellQuoteArgKeepsSuggestedPathOneArgument(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ arg, goos, want string }{
		{"/home/u/repo/.jevguard.json", "linux", "/home/u/repo/.jevguard.json"},
		{`C:\Users\RUNNER~1\repo\.jevguard.json`, "windows", `C:\Users\RUNNER~1\repo\.jevguard.json`},
		{"/Users/Jane Doe/repo/.jevguard.json", "darwin", "'/Users/Jane Doe/repo/.jevguard.json'"},
		{"/tmp/it's/.jevguard.json", "linux", `'/tmp/it'\''s/.jevguard.json'`},
		{`C:\Users\Jane Doe\repo\.jevguard.json`, "windows", `"C:\Users\Jane Doe\repo\.jevguard.json"`},
	} {
		if got := shellQuoteArg(tc.arg, tc.goos); got != tc.want {
			t.Errorf("shellQuoteArg(%q, %q) = %s, want %s", tc.arg, tc.goos, got, tc.want)
		}
	}
}

// The doctor probe must not honour proxy settings from the environment, or it
// would report a network path that real evaluations never use.
func TestDoctorDefaultClientIgnoresEnvironmentProxy(t *testing.T) {
	t.Parallel()
	transport, ok := defaultDoctorClient().Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("expected *http.Transport, got %T", defaultDoctorClient().Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("doctor transport must not use a proxy from the environment")
	}
}

// JEV_GUARD_HOME no longer moves session state. doctor warns a user who still has it
// set, names where session state lives instead, and stays quiet when it is unset.
func TestDoctorWarnsWhenJevGuardHomeIsSet(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), ".jevguard")
	testprofile.UseStateDir(t, stateDir)
	ignored := filepath.Join(t.TempDir(), "custom-guard-home")
	t.Setenv("JEV_GUARD_HOME", ignored)
	out, code := doctorRun(t, &Runner{}, doctorConfig(t), t.TempDir(), t.TempDir(), true)
	want := "[WARN] Session state: JEV_GUARD_HOME is set to " + ignored + " but ignored; session state is stored in " + filepath.Join(stateDir, "sessions")
	if code != 0 || !strings.Contains(out, want) {
		t.Fatalf("expected %q, exit 0; got exit %d:\n%s", want, code, out)
	}

	os.Unsetenv("JEV_GUARD_HOME")
	out, _ = doctorRun(t, &Runner{}, doctorConfig(t), t.TempDir(), t.TempDir(), true)
	if strings.Contains(out, "JEV_GUARD_HOME") {
		t.Fatalf("doctor mentions JEV_GUARD_HOME although it is unset:\n%s", out)
	}
}

// A Codex gate hook from before --codex-hook answers a block with exit code
// 2, which older Codex releases on Windows lose, so doctor warns on every
// platform without asking Codex for its version.
func TestDoctorWarnsCodexGateWithoutCodexHookFlag(t *testing.T) {
	exe := fakeGuardExe(t)
	for name, tc := range map[string]struct {
		edit  func(hook map[string]interface{})
		warn  bool
		later bool
	}{
		"current": {edit: func(map[string]interface{}) {}},
		"legacy": {edit: func(h map[string]interface{}) {
			h["command"] = strings.TrimSuffix(h["command"].(string), " "+CodexHookFlag)
		}, warn: true},
		"legacy on Windows": {edit: func(h map[string]interface{}) {
			h["commandWindows"] = strings.TrimSuffix(h["command"].(string), " "+CodexHookFlag)
		}, warn: true},
		"legacy after current": {edit: func(h map[string]interface{}) {
			h["command"] = strings.TrimSuffix(h["command"].(string), " "+CodexHookFlag)
		}, warn: true, later: true},
	} {
		t.Run(name, func(t *testing.T) {
			cwd, home := t.TempDir(), t.TempDir()
			path := initSettingsPath("codex", "project", cwd, home)
			if _, err := installAgentHooks(path, "codex", exe); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var root map[string]map[string][]interface{}
			if err := json.Unmarshal(data, &root); err != nil {
				t.Fatal(err)
			}
			group := root["hooks"]["PreToolUse"][0].(map[string]interface{})
			handler := firstHandler(group)
			if tc.later {
				handler = map[string]interface{}{"type": "command", "command": handler["command"]}
				group["hooks"] = append(group["hooks"].([]interface{}), handler)
			}
			tc.edit(handler)
			if data, err = json.Marshal(root); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}

			out, code := doctorRun(t, &Runner{}, doctorConfig(t), cwd, home, true)
			warned := strings.Contains(out, "[WARN] Hooks (codex)") && strings.Contains(out, CodexHookFlag)
			if code != 0 || warned != tc.warn {
				t.Fatalf("exit %d, want warning=%v:\n%s", code, tc.warn, out)
			}
			if tc.warn && (!strings.Contains(out, "jev-guard init --agent codex") || !strings.Contains(out, "/hooks")) {
				t.Fatalf("warning must name the fix and the re-approval:\n%s", out)
			}
			if !tc.warn && strings.Contains(out, "[WARN] Hooks (codex)") {
				t.Fatalf("current hook must not warn:\n%s", out)
			}
		})
	}
}

// doctor shows the audit log limit in effect, where it comes from, and how
// large the log and its rotated file are.
func TestDoctorAuditLogShowsLimitAndSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 1536)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 25 << 20
	cfg.Sources["audit_log_max_bytes"] = "user config"
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	prefix := "[OK]   "
	if runtime.GOOS != "windows" && auditRotationSupported && !strings.Contains(out, "Rename and retention are unverified") {
		t.Fatalf("missing rotation qualification: %s", out)
	}
	if runtime.GOOS == "windows" {
		prefix = "[WARN] "
	}
	if code != 0 || !strings.Contains(out, prefix+"Audit log size: 1.5 KiB of a 25 MiB limit (user config)") {
		t.Fatalf("expected the default limit and size, exit %d:\n%s", code, out)
	}

	if err := os.WriteFile(path+".1", []byte(strings.Repeat("x", 2048)), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.AuditLogMaxBytes = 2048
	cfg.Sources["audit_log_max_bytes"] = "user config"
	out, code = doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || !strings.Contains(out, prefix+"Audit log size: 1.5 KiB of a 2 KiB limit (user config), plus 2 KiB in "+path+".1") {
		t.Fatalf("expected the user limit and the rotated size, exit %d:\n%s", code, out)
	}
}

// A negative limit means no limit: doctor says the log is never rotated.
func TestDoctorAuditLogShowsNoLimit(t *testing.T) {
	for _, limit := range []int64{-1, math.MinInt64} {
		cfg := doctorConfig(t)
		cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
		cfg.AuditLogMaxBytes = limit
		cfg.Sources["audit_log_max_bytes"] = "user config"
		out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
		want := fmt.Sprintf("[OK]   Audit log size: 0 B (not created yet), no limit (user config sets audit_log_max_bytes to %d); the log is never rotated and grows without bound", limit)
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("limit %d: expected %q, exit %d:\n%s", limit, want, code, out)
		}
	}
}

// With no limit Append never touches <log>.1 or <log>.lock, so doctor leaves
// them alone: something odd there neither fails doctor nor is changed by it.
func TestDoctorAuditLogNoLimitIgnoresRotationSiblings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.Mkdir(path+".1", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".lock", []byte("unrelated\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = path
	cfg.AuditLogMaxBytes = -1
	cfg.Sources["audit_log_max_bytes"] = "user config"
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || strings.Contains(out, "unusable") || !strings.Contains(out, "no limit (user config sets audit_log_max_bytes to -1)") {
		t.Fatalf("no limit should not inspect the rotation siblings, exit %d:\n%s", code, out)
	}
	if after, err := os.Stat(path + ".lock"); err != nil || after.Mode() != before.Mode() {
		t.Fatalf("doctor changed %s.lock: mode %v -> %v (err %v)", path, before.Mode(), after.Mode(), err)
	}
}

// doctor checks the rotation lock as rotation's open would, without opening
// it: a missing lock is fine and is not created, and a link there fails
// without being followed.
func TestDoctorAuditLogChecksRotationLockLikeRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 25 << 20
	cfg.Sources["audit_log_max_bytes"] = "user config"
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	lockIssue := strings.Contains(out, "rotation lock")
	if runtime.GOOS == "windows" {
		// Windows always notes that lock write access (an ACL question) is unverified;
		// any other mention of the lock is still a problem.
		lockIssue = strings.Count(out, "rotation lock") != strings.Count(out, "rotation lock "+path+".lock unverified (Windows ACLs)")
	}
	if code != 0 || lockIssue {
		t.Fatalf("a missing lock should pass, exit %d:\n%s", code, out)
	}
	if _, err := os.Lstat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("doctor created the lock file (err %v)", err)
	}

	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".lock"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	out, code = doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log: rotation lock "+path+".lock is unusable") {
		t.Fatalf("symlinked lock should fail, exit %d:\n%s", code, out)
	}
	if after, err := os.Stat(victim); err != nil || after.Mode() != before.Mode() {
		t.Fatalf("symlink target changed: mode %v -> %v (err %v)", before.Mode(), after.Mode(), err)
	}
}

// Where rotation cannot run (no cross-process lock), doctor warns that the
// limit does not apply instead of reporting it as if it did.
func TestDoctorAuditLogWarnsWhenRotationUnsupported(t *testing.T) {
	saved := auditRotationSupported
	auditRotationSupported = false
	t.Cleanup(func() { auditRotationSupported = saved })

	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 25 << 20
	cfg.Sources["audit_log_max_bytes"] = "user config"
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	want := "[WARN] Audit log size: 0 B (not created yet); the 25 MiB limit (user config) does not apply: rotation is not supported on this platform, so the log grows without bound"
	if code != 0 || !strings.Contains(out, want) || strings.Contains(out, "at the limit the log moves") {
		t.Fatalf("expected %q, exit %d:\n%s", want, code, out)
	}
}

// audit_log_max_bytes 0 turns the log off by the user's choice: doctor says
// so without failing, and reports no size.
func TestDoctorAuditLogOffByMaxBytesIsOK(t *testing.T) {
	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 0
	cfg.AuditLogOffReason = config.AuditLogOffByMaxBytes
	cfg.Sources["audit_log_max_bytes"] = "user config"
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || !strings.Contains(out, "[OK]   Audit log: off (user config sets audit_log_max_bytes to 0)\n") {
		t.Fatalf("expected the audit log reported off by choice, exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "Audit log size") {
		t.Fatalf("no size line expected when the log is off:\n%s", out)
	}
}

// A limit of 0 is never described as "no limit", even on a config that still
// carries a path: 0 means no audit log, not a log that is never rotated.
func TestDoctorAuditLogZeroLimitIsNotNoLimit(t *testing.T) {
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	cfg.AuditLogMaxBytes = 0
	cfg.Sources["audit_log_max_bytes"] = "user config"
	out, _ := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if strings.Contains(out, "Audit log size") || strings.Contains(out, "never rotated") {
		t.Fatalf("a 0 limit was reported as a size limit or as no limit:\n%s", out)
	}
}

// A link at the rotated path is reported, and not followed.
func TestDoctorAuditLogRotatedSymlinkFails(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(victim, path+".1"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 25 << 20
	cfg.Sources["audit_log_max_bytes"] = "user config"
	cfg.AuditLogPath = path
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] Audit log: rotated file "+path+".1 is unusable") || !strings.Contains(out, "symbolic link") {
		t.Fatalf("symlinked rotated file should fail, exit %d:\n%s", code, out)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "original\n" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

func TestDoctorDanglingConfigDiagnosticFails(t *testing.T) {
	cfg := doctorConfig(t)
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), cfg.UserConfigPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg.Diagnostics = []string{"user config symlink rejected"}
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "[FAIL] User config:") || !strings.Contains(out, cfg.Diagnostics[0]) {
		t.Fatalf("lost user config error, exit %d:\n%s", code, out)
	}
}

func TestDoctorWindowsAuditPermissionsUnverified(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows ACLs")
	}
	cfg := doctorConfig(t)
	cfg.AuditLogMaxBytes = 25 << 20
	cfg.Sources["audit_log_max_bytes"] = "user config"
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	lock := cfg.AuditLogPath + ".lock"
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || !strings.Contains(out, "[WARN] Audit log: creation permission unverified") || !strings.Contains(out, "write access to rotation lock "+lock+" unverified") || strings.Contains(out, "the log moves to") || strings.Contains(out, "[OK]   Audit log: directory for") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDoctorRotationNeedsReadableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || !auditRotationSupported {
		t.Skip("Unix rotation")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if f, err := os.Open(dir); err == nil {
		f.Close()
		t.Skip("can read mode 0300")
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(dir, "audit.jsonl")
	// The usual snapshot helper needs to list this deliberately unreadable directory.
	run := func() (string, int) {
		var out strings.Builder
		r := &Runner{Stdout: &out}
		code := r.runDoctor(cfg, t.TempDir(), t.TempDir(), true)
		return out.String(), code
	}
	out, code := run()
	if code != 1 || !strings.Contains(out, "rotation directory unavailable") || strings.Contains(out, "at the limit the log moves") {
		t.Fatalf("expected rotation failure, exit %d: %s", code, out)
	}
	cfg.AuditLogMaxBytes = -1
	out, code = run()
	if code != 0 || strings.Contains(out, "rotation directory unavailable") {
		t.Fatalf("unlimited log should pass, exit %d: %s", code, out)
	}
}

func TestDoctorRequiresUserConfigObject(t *testing.T) {
	for _, tc := range []struct {
		data   string
		code   int
		status string
	}{
		{"null\n", 1, "[FAIL] User config:"},
		{"{}\n", 0, "[OK]   User config:"},
	} {
		t.Run(strings.TrimSpace(tc.data), func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "config.json")
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := config.LoadConfigWithPaths(nil, path, filepath.Join(root, "trust.json"))
			cfg.AuditLogPath = ""
			out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
			if code != tc.code || !strings.Contains(out, tc.status) {
				t.Fatalf("exit %d: %s", code, out)
			}
		})
	}
}

func TestDoctorRotationNeedsWritableDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || !auditRotationSupported {
		t.Skip("Unix rotation")
	}
	dir := t.TempDir()
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(dir, "audit.jsonl")
	for _, suffix := range []string{"", ".1", ".lock"} {
		if err := os.WriteFile(cfg.AuditLogPath+suffix, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if os.Geteuid() == 0 {
		t.Skip("root can write mode 0500")
	}
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "rotation unavailable") || strings.Contains(out, "at the limit the log moves") {
		t.Fatalf("expected rotation failure, exit %d: %s", code, out)
	}
	cfg.AuditLogMaxBytes = -1
	out, code = doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out, "no limit") || strings.Contains(out, "rotation unavailable") {
		t.Fatalf("unexpected unlimited report, exit %d: %s", code, out)
	}
}

func TestDoctorWindowsExistingAuditLogAppendAccess(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows ACLs")
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(cfg.AuditLogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{1, -1} {
		cfg.AuditLogMaxBytes = limit
		out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
		if code != 0 || !strings.Contains(out, "[WARN] Audit log: append access to "+cfg.AuditLogPath+" unverified") {
			t.Fatalf("limit %d, exit %d: %s", limit, code, out)
		}
	}
}

func TestDoctorWindowsDefaultRequiresRotationOptIn(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows inheritance policy")
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "existing.jsonl")
	if err := os.WriteFile(cfg.AuditLogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || !strings.Contains(out, "Windows rotation requires a positive audit_log_max_bytes") || strings.Contains(out, "rotation lock") {
		t.Fatalf("exit %d: %s", code, out)
	}
}
