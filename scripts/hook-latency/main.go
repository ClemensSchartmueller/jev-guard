// Command hook-latency times end-to-end jev-guard hook invocations (process
// spawn → hook decision → exit) for the workloads of the #113 baseline table.
//
// Run it through scripts/hook-latency/run.sh, which builds the binary and
// starts this driver in a sandbox whose account home is a temp directory. The
// driver refuses to run when the binary's state directory is outside -work.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	apiKeyEnv = "TYPESAFE_API_KEY"
	noKeyNote = "not measured: no API key in " + apiKeyEnv + " or the user config"
)

type workload struct {
	name     string
	baseline string   // #113 measured median, as printed there
	args     []string // hook arguments; nil for the bare PreToolUse gate
	payload  []byte   // stdin; nil for no stdin
	want     string   // expected path, checked with eval
	network  bool     // needs the API key and sends a real TypeSafe request
}

type row struct {
	name, baseline, path, note string
	summary                    Summary
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hook-latency:", err)
		os.Exit(1)
	}
}

func run() error {
	bin := flag.String("bin", "", "jev-guard binary to time (required)")
	work := flag.String("work", "", "temp directory holding the isolated home; the workspace is created here (required)")
	runs := flag.Int("runs", 30, "timed runs per workload (at least 30)")
	warmup := flag.Int("warmup", 3, "untimed runs before each workload")
	caBench := flag.String("ca-bench", "", "go test -bench output of BenchmarkReadTrustedSystemRoots")
	checkPaths := flag.Bool("check-paths", true, "fail when a workload takes an unexpected path")
	baseURL := flag.String("base-url", "https://api.typesafe.ai", "TypeSafe origin for the cold-connection measurement")
	goVersion := flag.String("go-version", runtime.Version(), "Go version and flags used to build the binary")
	commit := flag.String("commit", "", "commit the binary was built from")
	userConfig := flag.String("user-config", "", "jev-guard user config to read the API key from when "+apiKeyEnv+" is unset")
	flag.Parse()
	if *bin == "" || *work == "" {
		return errors.New("-bin and -work are required")
	}
	if *runs < 30 {
		return errors.New("-runs must be at least 30")
	}
	workDir, err := filepath.Abs(*work)
	if err != nil {
		return err
	}
	if err := checkIsolated(*bin, workDir); err != nil {
		return err
	}
	ws, err := makeWorkspace(workDir)
	if err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	apiKey, keySource := os.Getenv(apiKeyEnv), apiKeyEnv
	if apiKey == "" && *userConfig != "" {
		// Same precedence as jev-guard: the environment variable wins.
		if data, err := os.ReadFile(*userConfig); err == nil {
			apiKey, keySource = apiKeyFromUserConfig(data), "user config"
		}
	}

	printHeader(*bin, *goVersion, *commit, *runs, *warmup, apiKey, keySource)

	var rows []row
	for _, w := range workloads(ws) {
		r := row{name: w.name, baseline: w.baseline}
		if w.network && apiKey == "" {
			r.note = noKeyNote
			rows = append(rows, r)
			continue
		}
		if w.payload != nil {
			path, err := evalPath(*bin, ws, w.payload)
			if err != nil {
				return fmt.Errorf("%s: %w", w.name, err)
			}
			r.path = path
			if *checkPaths && path != w.want {
				return fmt.Errorf("%s: takes the %s path, want %s", w.name, path, w.want)
			}
		}
		key := ""
		if w.network {
			key = apiKey
			// One real request first, so a rejected key or network failure
			// fails the run instead of being timed as a round trip.
			out, err := runEval(*bin, ws, w.payload, false, key)
			if err != nil {
				return fmt.Errorf("%s: %w", w.name, err)
			}
			if err := checkTypeSafeAnswered(out); err != nil {
				return fmt.Errorf("%s: %w", w.name, err)
			}
		}
		samples, err := timeHook(*bin, ws, w, key, *warmup, *runs)
		if err != nil {
			return fmt.Errorf("%s: %w", w.name, err)
		}
		r.summary = summarize(samples)
		rows = append(rows, r)
	}

	ca := row{name: "Linux CA trust loading (one uncached load)", baseline: "11.3 ms"}
	if *caBench == "" {
		ca.note = "not measured: no -ca-bench output"
	} else if out, err := os.ReadFile(*caBench); err != nil {
		return err
	} else if samples := parseBenchSamples(out, "BenchmarkReadTrustedSystemRoots"); len(samples) == 0 {
		ca.note = "not measured: no benchmark samples"
	} else {
		ca.path, ca.summary = "in-process", summarize(samples)
	}
	rows = append(rows, ca)

	tlsRow := row{name: "Cold DNS + TCP + TLS to TypeSafe", baseline: "~46 ms"}
	if apiKey == "" {
		tlsRow.note = noKeyNote
	} else {
		summary, note, err := timeColdConnect(*baseURL, *warmup, *runs)
		if err != nil {
			return fmt.Errorf("cold connection: %w", err)
		}
		tlsRow.path, tlsRow.summary, tlsRow.note = "in-process", summary, note
	}
	rows = append(rows, tlsRow)

	printTable(rows)
	return nil
}

// checkIsolated makes sure the binary keeps its state under work, so timing
// runs never read or write the real ~/.jevguard.
func checkIsolated(bin, work string) error {
	out, err := exec.Command(bin, "status").CombinedOutput()
	if err != nil {
		return fmt.Errorf("jev-guard status: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && key == "Home Directory" {
			dir := strings.TrimSpace(value)
			if rel, err := filepath.Rel(work, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil
			}
			return errors.New("jev-guard state directory is outside -work; run through scripts/hook-latency/run.sh")
		}
	}
	return errors.New("could not find the state directory in jev-guard status output")
}

func makeWorkspace(work string) (string, error) {
	ws := filepath.Join(work, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("# bench\n\nA small file for read workloads.\n"), 0o644); err != nil {
		return "", err
	}
	git := func(args ...string) error {
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	steps := [][]string{
		{"init", "-q"},
		{"add", "README.md"},
		{"-c", "user.name=bench", "-c", "user.email=bench@example.invalid", "commit", "-q", "-m", "init"},
	}
	for _, step := range steps {
		if err := git(step...); err != nil {
			return "", err
		}
	}
	return ws, nil
}

// sessions numbers the payloads preToolUse builds.
var sessions int

// preToolUse builds a payload in the shape Claude Code sends to a PreToolUse
// hook. Each workload gets its own session, so a hold in one workload cannot
// change the session state another one is timed with.
func preToolUse(ws, tool string, input map[string]string) []byte {
	sessions++
	payload, err := json.Marshal(map[string]any{
		"session_id":      fmt.Sprintf("hook-latency-%02d", sessions),
		"hook_event_name": "PreToolUse",
		"permission_mode": "default",
		"tool_use_id":     fmt.Sprintf("toolu_bench_%02d", sessions),
		"cwd":             ws,
		"tool_name":       tool,
		"tool_input":      input,
	})
	if err != nil {
		panic(err)
	}
	return payload
}

func bashCall(ws, command string) []byte {
	return preToolUse(ws, "Bash", map[string]string{"command": command})
}

func writeCall(ws, name string, size int) []byte {
	line := "The quick brown fox jumps over the lazy dog 0123456789.\n"
	content := strings.Repeat(line, size/len(line)+1)[:size]
	return preToolUse(ws, "Write", map[string]string{"file_path": filepath.Join(ws, name), "content": content})
}

func workloads(ws string) []workload {
	words := make([]string, 500)
	for i := range words {
		words[i] = fmt.Sprintf("word%03d", i)
	}
	return []workload{
		{name: "Process startup (`--version`)", baseline: "5.1 ms", args: []string{"--version"}},
		{name: "Simple fast path: `Read README.md`", baseline: "6.0 ms", payload: preToolUse(ws, "Read", map[string]string{"file_path": filepath.Join(ws, "README.md")}), want: pathFast},
		{name: "Simple fast path: `git status`", baseline: "6.0 ms", payload: bashCall(ws, "git status"), want: pathFast},
		{name: "Heavy fast path: 500-word `Bash` `echo`", baseline: "41.7 ms", payload: bashCall(ws, "echo "+strings.Join(words, " ")), want: pathFast},
		{name: "Large `Write` offline prep: 200 KB", baseline: "26.0 ms", payload: writeCall(ws, "big-200k.txt", 200*1024), want: pathTypeSafe},
		{name: "Large `Write` offline prep: 1 MB", baseline: "66.4 ms", payload: writeCall(ws, "big-1m.txt", 1024*1024), want: pathTypeSafe},
		{name: "Phase 2 pipeline: `git log --oneline -50 | head -20`", baseline: "TypeSafe (~285 ms)", payload: bashCall(ws, "git log --oneline -50 | head -20"), want: pathFast},
		{name: "Phase 2 Git: `git rev-parse HEAD`", baseline: "TypeSafe (~285 ms)", payload: bashCall(ws, "git rev-parse HEAD"), want: pathFast},
		{name: "Phase 2 read: `cat README.md`", baseline: "TypeSafe (~285 ms)", payload: bashCall(ws, "cat README.md"), want: pathFast},
		{name: "TypeSafe round trip: small `Write` (end-to-end hook)", baseline: "~200–600 ms", payload: writeCall(ws, "notes.txt", 64), want: pathTypeSafe, network: true},
	}
}

// hookEnv is the environment for a hook process: the driver's own, with the
// API key only when the workload needs it.
func hookEnv(apiKey string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, apiKeyEnv+"=") {
			env = append(env, kv)
		}
	}
	if apiKey != "" {
		env = append(env, apiKeyEnv+"="+apiKey)
	}
	return env
}

// runEval runs `jev-guard eval --json` on payload. With offline it passes
// --offline and no API key; otherwise it passes apiKey and makes a real
// TypeSafe request.
func runEval(bin, ws string, payload []byte, offline bool, apiKey string) ([]byte, error) {
	args := []string{"eval", "--payload", "-", "--json"}
	if offline {
		args, apiKey = append(args, "--offline"), ""
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = ws
	cmd.Env = hookEnv(apiKey)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("jev-guard eval: %w", err)
	}
	return out, nil
}

// evalPath asks `jev-guard eval --offline --json` which path the payload takes.
func evalPath(bin, ws string, payload []byte) (string, error) {
	out, err := runEval(bin, ws, payload, true, "")
	if err != nil {
		return "", err
	}
	return classifyPath(out)
}

func timeHook(bin, ws string, w workload, apiKey string, warmup, runs int) ([]time.Duration, error) {
	env := hookEnv(apiKey)
	samples := make([]time.Duration, 0, runs)
	for i := 0; i < warmup+runs; i++ {
		cmd := exec.Command(bin, w.args...)
		cmd.Dir = ws
		cmd.Env = env
		if w.payload != nil {
			cmd.Stdin = bytes.NewReader(w.payload)
		}
		start := time.Now()
		err := cmd.Run()
		elapsed := time.Since(start)
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return nil, err // failed to start; a hold's nonzero exit is a normal result
		}
		if i >= warmup {
			samples = append(samples, elapsed)
		}
	}
	return samples, nil
}

// timeColdConnect measures a fresh DNS lookup, TCP connect and TLS handshake to
// the TypeSafe origin. It sends no HTTP request and no credentials.
func timeColdConnect(origin string, warmup, runs int) (Summary, string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return Summary{}, "", fmt.Errorf("invalid -base-url")
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return Summary{}, "", err
	}
	var total, dns, tcp, hs []time.Duration
	for i := 0; i < warmup+runs; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t0 := time.Now()
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		t1 := time.Now()
		if err != nil || len(addrs) == 0 {
			cancel()
			return Summary{}, "", fmt.Errorf("resolve %s: %v", host, err)
		}
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(addrs[0], port))
		t2 := time.Now()
		if err != nil {
			cancel()
			return Summary{}, "", err
		}
		conn := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
		err = conn.HandshakeContext(ctx)
		t3 := time.Now()
		conn.Close()
		cancel()
		if err != nil {
			return Summary{}, "", err
		}
		if i >= warmup {
			total = append(total, t3.Sub(t0))
			dns = append(dns, t1.Sub(t0))
			tcp = append(tcp, t2.Sub(t1))
			hs = append(hs, t3.Sub(t2))
		}
	}
	note := fmt.Sprintf("median DNS %s, TCP %s, TLS %s", ms(summarize(dns).Median), ms(summarize(tcp).Median), ms(summarize(hs).Median))
	return summarize(total), note, nil
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}

func printHeader(bin, goVersion, commit string, runs, warmup int, apiKey, keySource string) {
	version, _ := exec.Command(bin, "--version").Output()
	fmt.Printf("jev-guard:  %s\n", strings.TrimSpace(string(version)))
	if commit != "" {
		fmt.Printf("commit:     %s\n", commit)
	}
	fmt.Printf("go:         %s\n", goVersion)
	fmt.Printf("os:         %s, kernel %s, %s/%s\n", osName(), readTrim("/proc/sys/kernel/osrelease"), runtime.GOOS, runtime.GOARCH)
	fmt.Printf("cpu:        %s (%d logical CPUs)\n", cpuModel(), runtime.NumCPU())
	fmt.Printf("runs:       %d timed after %d warm-up per workload\n", runs, warmup)
	if apiKey != "" {
		fmt.Printf("api key:    from %s (network rows measured)\n", keySource)
	} else {
		fmt.Println("api key:    none (network rows not measured)")
	}
	fmt.Printf("date:       %s\n\n", time.Now().UTC().Format("2006-01-02"))
}

func printTable(rows []row) {
	fmt.Println("| Workload | #113 baseline (median) | Path | Runs | Median | p90 | Note |")
	fmt.Println("| :--- | ---: | :--- | ---: | ---: | ---: | :--- |")
	for _, r := range rows {
		r.name = strings.ReplaceAll(r.name, "|", `\|`)
		if r.path == "" {
			r.path = "n/a"
		}
		if r.summary.N == 0 {
			fmt.Printf("| %s | %s | n/a | 0 | — | — | %s |\n", r.name, r.baseline, r.note)
			continue
		}
		fmt.Printf("| %s | %s | %s | %d | %s | %s | %s |\n", r.name, r.baseline, r.path, r.summary.N, ms(r.summary.Median), ms(r.summary.P90), r.note)
	}
}

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func osName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(value, `"`)
		}
	}
	return runtime.GOOS
}

func cpuModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "model name" {
			return strings.TrimSpace(value)
		}
	}
	return "unknown"
}
