package installscripts_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const defaultRepo = "ClemensSchartmueller/jev-guard"

// scenario describes one installer run: the environment it sees, the fixture releases the fake
// download serves (keyed by URL path below https://github.com/), and the state of the machine.
type scenario struct {
	env      map[string]string
	releases map[string][]byte
	// existing, when non-nil, is the content of an already-installed binary.
	existing []byte
	// noHashTool leaves the installer without any SHA-256 tool.
	noHashTool bool
	// truncateDownloads makes the binary download write half the file and then fail.
	truncateDownloads bool
	// sourceTree runs the installer from a jev-guard source checkout with a fake Go toolchain.
	sourceTree bool
	// psVersionArg is passed to install.ps1 as -Version (ignored by install.sh).
	psVersionArg string
	// psHideFileHash prevents PowerShell from finding Get-FileHash.
	psHideFileHash bool
	// shHashTools, when non-nil, lists the only hash tools install.sh may find (ignored by
	// install.ps1).
	shHashTools []string
	// shHomeName overrides the shell fixture's home directory name.
	shHomeName string
	// psReplaceError simulates a Windows ReplaceFile failure.
	psReplaceError string
}

type request struct {
	url string
	out string
}

type result struct {
	err        error
	output     string
	requests   []request
	builds     []string
	installDir string
	target     string
}

// installer runs one of the install scripts against a scenario.
type installer interface {
	name() string
	asset() string
	// executable reports whether the installed binary must carry an executable mode bit.
	executable() bool
	run(t *testing.T, sc scenario) result
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// installers returns every installer this machine can run: install.sh under bash on Unix, and
// install.ps1 under each PowerShell found (pwsh, and Windows PowerShell on Windows).
func installers(t *testing.T) []installer {
	t.Helper()
	var out []installer
	if runtime.GOOS != "windows" {
		if sh := newShInstaller(t); sh != nil {
			out = append(out, sh)
		}
	}
	for _, exe := range []string{"pwsh", "powershell"} {
		if path, err := exec.LookPath(exe); err == nil {
			out = append(out, &psInstaller{exe: exe, path: path, root: repoRoot(t)})
		}
	}
	if len(out) == 0 {
		t.Skip("no shell available to run the install scripts")
	}
	return out
}

// forEachInstaller runs body as a parallel subtest for every available installer.
func forEachInstaller(t *testing.T, body func(t *testing.T, in installer)) {
	t.Helper()
	for _, in := range installers(t) {
		t.Run(in.name(), func(t *testing.T) {
			t.Parallel()
			body(t, in)
		})
	}
}

// release returns fixture files for one release of repo at ref ("latest" or a tag): the asset
// with binary as content, and checksums.txt with checksums as content.
func release(repo, ref, asset string, binary []byte, checksums string) map[string][]byte {
	base := repo + "/releases/download/" + ref + "/"
	if ref == "latest" {
		base = repo + "/releases/latest/download/"
	}
	return map[string][]byte{
		base + asset:           binary,
		base + "checksums.txt": []byte(checksums),
	}
}

// checksumLine is a checksums.txt line in sha256sum's output format.
func checksumLine(name string, content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

// goodRelease is a release whose checksums.txt matches its binary, listed among the other
// platforms' binaries as in a real release.
func goodRelease(in installer, repo, ref string, binary []byte) map[string][]byte {
	sums := checksumLine("jev-guard-darwin-arm64", []byte("other platform")) +
		checksumLine(in.asset(), binary) +
		checksumLine("jev-guard-linux-arm64", []byte("another platform"))
	return release(repo, ref, in.asset(), binary, sums)
}

func releaseURL(repo, ref, file string) string {
	if ref == "latest" {
		return "https://github.com/" + repo + "/releases/latest/download/" + file
	}
	return "https://github.com/" + repo + "/releases/download/" + ref + "/" + file
}

func requestedURLs(res result) []string {
	urls := make([]string, 0, len(res.requests))
	for _, r := range res.requests {
		urls = append(urls, r.url)
	}
	return urls
}

func requireSuccess(t *testing.T, res result) {
	t.Helper()
	if res.err != nil {
		t.Fatalf("installer failed: %v\n%s", res.err, res.output)
	}
}

func requireFailure(t *testing.T, res result, wantOutput string) {
	t.Helper()
	if res.err == nil {
		t.Fatalf("installer succeeded, want failure\n%s", res.output)
	}
	var exitErr *exec.ExitError
	if !errors.As(res.err, &exitErr) {
		t.Fatalf("installer did not run: %v\n%s", res.err, res.output)
	}
	if !strings.Contains(strings.ToLower(res.output), strings.ToLower(wantOutput)) {
		t.Fatalf("output does not mention %q:\n%s", wantOutput, res.output)
	}
}

// requireInstalled checks the target holds want and nothing else was left in the install dir.
func requireInstalled(t *testing.T, in installer, res result, want []byte) {
	t.Helper()
	got, err := os.ReadFile(res.target)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("installed binary = %q, want %q", got, want)
	}
	if in.executable() {
		info, err := os.Stat(res.target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("installed binary mode = %v, want executable", info.Mode())
		}
	}
	requireOnlyTarget(t, res)
}

// requireUntouched checks a failed run left the previous install (or its absence) as it was
// and left no staging files behind.
func requireUntouched(t *testing.T, res result, existing []byte) {
	t.Helper()
	got, err := os.ReadFile(res.target)
	switch {
	case existing == nil && err == nil:
		t.Fatalf("failed install left a binary at %s: %q", res.target, got)
	case existing == nil && !errors.Is(err, os.ErrNotExist):
		t.Fatalf("stat target: %v", err)
	case existing != nil && err != nil:
		t.Fatalf("failed install removed the existing binary: %v", err)
	case existing != nil && string(got) != string(existing):
		t.Fatalf("failed install changed the existing binary to %q", got)
	}
	requireOnlyTarget(t, res)
}

func requireOnlyTarget(t *testing.T, res result) {
	t.Helper()
	entries, err := os.ReadDir(res.installDir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Join(res.installDir, e.Name()) != res.target {
			t.Errorf("install dir holds leftover %q", e.Name())
		}
	}
}

// requireStagedInInstallDir checks each written file went to a temporary path inside the
// install dir rather than straight to the target, so the final step can be a rename.
func requireStagedInInstallDir(t *testing.T, res result, paths []string) {
	t.Helper()
	if len(paths) == 0 {
		t.Fatal("installer wrote no binary")
	}
	for _, p := range paths {
		if filepath.Clean(p) == filepath.Clean(res.target) {
			t.Errorf("binary written straight to the target %s", p)
		}
		if !sameDir(filepath.Dir(p), res.installDir) {
			t.Errorf("binary staged at %s, want a file in %s", p, res.installDir)
		}
	}
}

func sameDir(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ai, bi)
}

// binaryWrites returns where the installer wrote the downloaded binary.
func binaryWrites(res result, asset string) []string {
	var out []string
	for _, r := range res.requests {
		if strings.HasSuffix(r.url, "/"+asset) {
			out = append(out, r.out)
		}
	}
	return out
}

func writeFile(t *testing.T, path string, content []byte, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, perm); err != nil {
		t.Fatal(err)
	}
}

func writeReleases(t *testing.T, dir string, releases map[string][]byte) {
	t.Helper()
	for rel, content := range releases {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), content, 0o644)
	}
}

// writeSourceTree makes dir look like a jev-guard checkout to the installer.
func writeSourceTree(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "go.mod"), []byte("module jev-guard\n\ngo 1.24\n"), 0o644)
	writeFile(t, filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
}

// readLog parses the fake tools' log: one tab-separated record per line.
func readLog(t *testing.T, path string) (requests []request, builds []string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		fields := strings.Split(line, "\t")
		switch {
		case len(fields) == 3 && fields[0] == "download":
			requests = append(requests, request{url: fields[1], out: fields[2]})
		case len(fields) == 2 && fields[0] == "build":
			builds = append(builds, fields[1])
		}
	}
	return requests, builds
}
