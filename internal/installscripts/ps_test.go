package installscripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// psHarness runs install.ps1 with Invoke-WebRequest (and, per scenario, go and Get-FileHash)
// replaced by functions. Functions take precedence over cmdlets and applications, and the
// script sees the functions of the scope that invokes it.
const psHarness = `$ErrorActionPreference = 'Stop'

function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    [System.IO.File]::AppendAllText($env:FAKE_LOG, "download` + "`t" + `$Uri` + "`t" + `$OutFile` + "`n" + `")
    if ($Uri -notlike 'https://github.com/*') { throw "unexpected URL $Uri" }
    $src = Join-Path $env:FAKE_FIXTURES $Uri.Substring('https://github.com/'.Length)
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "404 Not Found: $Uri" }
    $bytes = [System.IO.File]::ReadAllBytes($src)
    if ($env:FAKE_TRUNCATE -and $Uri -notlike '*/checksums.txt') {
        [System.IO.File]::WriteAllBytes($OutFile, [byte[]]$bytes[0..2])
        throw 'The response ended prematurely.'
    }
    [System.IO.File]::WriteAllBytes($OutFile, $bytes)
}

if ($env:FAKE_SOURCE_TREE) {
    function go {
        $out = $args[[Array]::IndexOf($args, '-o') + 1]
        [System.IO.File]::AppendAllText($env:FAKE_LOG, "build` + "`t" + `$out` + "`n" + `")
        [System.IO.File]::WriteAllText($out, 'built-from-source')
        $global:LASTEXITCODE = 0
    }
}

if ($env:FAKE_NO_HASH_TOOL) {
    function Get-FileHash {
        throw [System.Management.Automation.CommandNotFoundException]::new('Get-FileHash is not available')
    }
}

$installArgs = @{ InstallDir = $env:FAKE_INSTALL_DIR; NoPathUpdate = $true }
if ($env:FAKE_VERSION_ARG) { $installArgs.Version = $env:FAKE_VERSION_ARG }
& $env:FAKE_SCRIPT @installArgs
`

type psInstaller struct {
	exe  string
	path string
	root string
}

func (p *psInstaller) name() string  { return "install.ps1/" + p.exe }
func (p *psInstaller) asset() string { return "jev-guard-windows-amd64.exe" }

// executable is false: Windows runs .exe files by name, and pwsh elsewhere is only a test host.
func (p *psInstaller) executable() bool { return false }

func (p *psInstaller) run(t *testing.T, sc scenario) result {
	t.Helper()
	base := t.TempDir()
	fixtures := filepath.Join(base, "fixtures")
	work := filepath.Join(base, "work")
	logPath := filepath.Join(base, "log")
	harness := filepath.Join(base, "harness.ps1")
	for _, dir := range []string{fixtures, work} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installDir := filepath.Join(base, "install dir", "bin")
	target := filepath.Join(installDir, "jev-guard.exe")
	if sc.existing != nil {
		writeFile(t, target, sc.existing, 0o755)
	}
	writeReleases(t, fixtures, sc.releases)
	if sc.sourceTree {
		writeSourceTree(t, work)
	}
	writeFile(t, harness, []byte(psHarness), 0o644)

	cmd := exec.Command(p.path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", harness)
	cmd.Dir = work
	cmd.Env = append(scrubbedEnv(),
		"FAKE_LOG="+logPath,
		"FAKE_FIXTURES="+fixtures,
		"FAKE_INSTALL_DIR="+installDir,
		"FAKE_SCRIPT="+filepath.Join(p.root, "install.ps1"),
	)
	if sc.truncateDownloads {
		cmd.Env = append(cmd.Env, "FAKE_TRUNCATE=1")
	}
	if sc.sourceTree {
		cmd.Env = append(cmd.Env, "FAKE_SOURCE_TREE=1")
	}
	if sc.noHashTool {
		cmd.Env = append(cmd.Env, "FAKE_NO_HASH_TOOL=1")
	}
	if sc.psVersionArg != "" {
		cmd.Env = append(cmd.Env, "FAKE_VERSION_ARG="+sc.psVersionArg)
	}
	for k, v := range sc.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	requests, builds := readLog(t, logPath)
	return result{err: err, output: string(out), requests: requests, builds: builds, installDir: installDir, target: target}
}

// scrubbedEnv is the test process's environment without the variables the installers read,
// so a CI runner's GITHUB_REPOSITORY or a developer's JEV_GUARD_* cannot leak into a scenario.
func scrubbedEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "JEV_GUARD_") || upper == "GITHUB_REPOSITORY" || strings.HasPrefix(upper, "FAKE_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func TestInstallPs1VersionParameterOverridesEnvironment(t *testing.T) {
	t.Parallel()
	for _, in := range installers(t) {
		ps, ok := in.(*psInstaller)
		if !ok {
			continue
		}
		t.Run(ps.exe, func(t *testing.T) {
			t.Parallel()
			res := ps.run(t, scenario{
				env:          map[string]string{"JEV_GUARD_VERSION": "v0.5.0"},
				psVersionArg: "v0.6.0",
				releases:     goodRelease(ps, defaultRepo, "v0.6.0", releaseBinary),
			})
			requireSuccess(t, res)
			requireInstalled(t, ps, res, releaseBinary)
			requireRequested(t, res,
				releaseURL(defaultRepo, "v0.6.0", "checksums.txt"),
				releaseURL(defaultRepo, "v0.6.0", ps.asset()),
			)
		})
	}
}
