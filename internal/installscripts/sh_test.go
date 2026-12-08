package installscripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// shTools are the host commands install.sh may use besides curl, uname, go, and the hash
// tools, which the tests provide or withhold per scenario.
var shTools = []string{"awk", "cat", "chmod", "date", "grep", "mkdir", "mktemp", "mv", "rm", "tr"}

// shHashTools are the SHA-256 tools install.sh knows how to use.
var shHashTools = []string{"sha256sum", "shasum"}

// fakeCurl serves URLs below https://github.com/ from $FAKE_FIXTURES and logs each request.
const fakeCurl = `out=""
url=""
proto=""
proto_redir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --proto) proto="$2"; shift 2 ;;
    --proto-redir) proto_redir="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [ "$proto" != '=https' ] || [ "$proto_redir" != '=https' ]; then
  echo "curl: expected HTTPS-only downloads and redirects" >&2
  exit 1
fi
printf 'download\t%s\t%s\n' "$url" "$out" >> "$FAKE_LOG"
src="$FAKE_FIXTURES/${url#https://github.com/}"
case "$url" in https://github.com/*) ;; *) echo "curl: unexpected URL $url" >&2; exit 6 ;; esac
if [ ! -f "$src" ]; then echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; fi
case "$url" in
  */checksums.txt) ;;
  *) if [ -n "${FAKE_TRUNCATE:-}" ]; then head -c 3 "$src" > "$out"; echo "curl: (18) transfer closed" >&2; exit 18; fi ;;
esac
cat "$src" > "$out"
`

// fakeUname reports Linux on x86_64 so fixture asset names do not depend on the host.
const fakeUname = `case "$1" in
  -s) echo Linux ;;
  -m) echo x86_64 ;;
  *) echo "uname: unexpected $1" >&2; exit 1 ;;
esac
`

// fakeGo stands in for "go build -o <out> .": it logs and writes <out>.
const fakeGo = `out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'build\t%s\n' "$out" >> "$FAKE_LOG"
printf 'built-from-source' > "$out"
`

type shInstaller struct {
	bash  string
	tools map[string]string
	root  string
}

// newShInstaller returns nil when the host lacks bash.
func newShInstaller(t *testing.T) *shInstaller {
	t.Helper()
	bashName := "bash"
	if runtime.GOOS == "darwin" {
		bashName = "/bin/bash"
	}
	bash, err := exec.LookPath(bashName)
	if err != nil {
		return nil
	}
	tools := map[string]string{}
	for _, name := range append(append([]string{"head"}, shTools...), shHashTools...) {
		if path, err := exec.LookPath(name); err == nil {
			tools[name] = path
		}
	}
	return &shInstaller{bash: bash, tools: tools, root: repoRoot(t)}
}

func (s *shInstaller) name() string     { return "install.sh" }
func (s *shInstaller) asset() string    { return "jev-guard-linux-amd64" }
func (s *shInstaller) executable() bool { return true }

func (s *shInstaller) hashTools() []string {
	var out []string
	for _, name := range shHashTools {
		if _, ok := s.tools[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

func (s *shInstaller) run(t *testing.T, sc scenario) result {
	t.Helper()
	base := t.TempDir()
	homeName := sc.shHomeName
	if homeName == "" {
		homeName = "home"
	}
	home := filepath.Join(base, homeName)
	fixtures := filepath.Join(base, "fixtures")
	bin := filepath.Join(base, "bin")
	work := filepath.Join(base, "work")
	logPath := filepath.Join(base, "log")
	for _, dir := range []string{home, fixtures, bin, work} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installDir := filepath.Join(home, ".jevguard", "bin")
	target := filepath.Join(installDir, "jev-guard")
	if sc.existing != nil {
		writeFile(t, target, sc.existing, 0o755)
	}
	writeReleases(t, fixtures, sc.releases)
	if sc.sourceTree {
		writeSourceTree(t, work)
		s.writeTool(t, bin, "go", fakeGo)
	}

	s.writeTool(t, bin, "curl", fakeCurl)
	s.writeTool(t, bin, "uname", fakeUname)
	for _, name := range append([]string{"head"}, shTools...) {
		s.linkTool(t, bin, name)
	}
	hashTools := s.hashTools()
	if sc.shHashTools != nil {
		hashTools = sc.shHashTools
	}
	if sc.noHashTool {
		hashTools = nil
	}
	for _, name := range hashTools {
		s.linkTool(t, bin, name)
	}

	cmd := exec.Command(s.bash, filepath.Join(s.root, "install.sh"))
	cmd.Dir = work
	cmd.Env = []string{
		"PATH=" + bin,
		"HOME=" + home,
		"FAKE_LOG=" + logPath,
		"FAKE_FIXTURES=" + fixtures,
	}
	if sc.truncateDownloads {
		cmd.Env = append(cmd.Env, "FAKE_TRUNCATE=1")
	}
	for k, v := range sc.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	requests, builds := readLog(t, logPath)
	return result{err: err, output: string(out), requests: requests, builds: builds, installDir: installDir, target: target}
}

func (s *shInstaller) writeTool(t *testing.T, bin, name, body string) {
	t.Helper()
	writeFile(t, filepath.Join(bin, name), []byte("#!"+s.bash+"\n"+body), 0o755)
}

func (s *shInstaller) linkTool(t *testing.T, bin, name string) {
	t.Helper()
	path, ok := s.tools[name]
	if !ok {
		t.Fatalf("host lacks %s, which install.sh needs", name)
	}
	if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
		t.Fatal(err)
	}
}

func TestInstallShVerifiesWithEachSHA256Tool(t *testing.T) {
	t.Parallel()
	sh := newShInstaller(t)
	if sh == nil || runtime.GOOS == "windows" {
		t.Skip("install.sh needs bash on Unix")
	}
	tools := sh.hashTools()
	if len(tools) == 0 {
		t.Skip("host has no SHA-256 tool")
	}
	for _, tool := range tools {
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			ok := sh.run(t, scenario{
				releases:    goodRelease(sh, defaultRepo, "latest", releaseBinary),
				shHashTools: []string{tool},
				shHomeName:  "home\\with-backslash",
			})
			requireSuccess(t, ok)
			requireInstalled(t, sh, ok, releaseBinary)

			tampered := goodRelease(sh, defaultRepo, "latest", releaseBinary)
			tampered[defaultRepo+"/releases/latest/download/"+sh.asset()] = []byte("tampered binary")
			bad := sh.run(t, scenario{releases: tampered, shHashTools: []string{tool}})
			requireFailure(t, bad, "checksum mismatch")
			requireUntouched(t, bad, nil)
		})
	}
}

func TestInstallShChecksForSHA256ToolBeforeDownloading(t *testing.T) {
	t.Parallel()
	sh := newShInstaller(t)
	if sh == nil || runtime.GOOS == "windows" {
		t.Skip("install.sh needs bash on Unix")
	}
	res := sh.run(t, scenario{
		releases:   goodRelease(sh, defaultRepo, "latest", releaseBinary),
		noHashTool: true,
	})
	requireFailure(t, res, "SHA-256")
	requireRequested(t, res)
}
