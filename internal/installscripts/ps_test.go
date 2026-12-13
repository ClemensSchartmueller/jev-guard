package installscripts_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// psHarness supplies downloaded files and a fake Go build from the fixture directory.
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

# Windows PowerShell may derive its automatic HOME variable from the account profile.
Set-Variable -Name HOME -Value $env:USERPROFILE -Scope Script -Force

if ($env:FAKE_HIDE_FILE_HASH) {
    # Keep the commands the installer needs available without autoloading Get-FileHash.
    Import-Module Microsoft.PowerShell.Management
    Remove-Module Microsoft.PowerShell.Utility -ErrorAction SilentlyContinue
    Import-Module Microsoft.PowerShell.Utility -Cmdlet Write-Host
    $PSModuleAutoLoadingPreference = 'None'
    if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
        throw 'Test setup failed to hide Get-FileHash.'
    }
}

$script = $env:FAKE_SCRIPT
if ($env:FAKE_REPLACE_ERROR) {
    # Supplement the real filesystem tests with the Windows failure states that are hard to
    # reproduce on demand. Only the replacement itself is simulated.
    Add-Type -TypeDefinition @'
using System;
using System.IO;

public static class ReplaceFileFixture {
    public static void Replace(string staged, string target, string backup) {
        int error = int.Parse(Environment.GetEnvironmentVariable("FAKE_REPLACE_ERROR"));
        if (error == 1176 || error == 1177) {
            File.Delete(target);
        }
        throw new IOException("Simulated ReplaceFile failure", unchecked((int)0x80070000) | error);
    }
}
'@
    $script = Join-Path $env:USERPROFILE 'replace-fixture.ps1'
    $source = [IO.File]::ReadAllText($env:FAKE_SCRIPT)
    if (!$source.Contains('[System.IO.File]::Replace(')) { throw 'install.ps1 no longer calls [System.IO.File]::Replace(' }
    [IO.File]::WriteAllText($script, $source.Replace('[System.IO.File]::Replace(', '[ReplaceFileFixture]::Replace('))
}
if ($env:FAKE_NO_HASH_TOOL) {
    # Fail only the SHA-256 provider initialization so the installer handles the failure.
    $source = [IO.File]::ReadAllText($script)
    $factory = '[System.Security.Cryptography.SHA256]::Create()'
    if (!$source.Contains($factory)) { throw 'install.ps1 no longer uses the SHA-256 factory.' }
    $script = Join-Path $env:USERPROFILE 'hash-fixture.ps1'
    [IO.File]::WriteAllText($script, $source.Replace($factory, '$(throw "Simulated unavailable SHA-256 provider")'))
}

function Get-RealInstallSnapshot {
    # Only the installer's write target: hooks write sessions/ and logs concurrently.
    $dir = Join-Path (Join-Path $env:FAKE_REAL_HOME '.jevguard') 'bin'
    if (Test-Path -LiteralPath $dir) {
        Get-Item -LiteralPath $dir -Force
        Get-ChildItem -LiteralPath $dir -Force -Recurse
    }
}

function Get-RealInstallState {
    Get-RealInstallSnapshot | ForEach-Object {
        @($_.FullName, $_.Attributes, $_.Length, $_.LastWriteTimeUtc.Ticks) -join '|'
    }
}

$realInstallBefore = (Get-RealInstallState) -join [Environment]::NewLine
$userPathBefore = [Environment]::GetEnvironmentVariable('Path', 'User')
$installArgs = @{ InstallDir = $env:FAKE_INSTALL_DIR; NoPathUpdate = $true }
if ($env:FAKE_VERSION_ARG) { $installArgs.Version = $env:FAKE_VERSION_ARG }
try {
    & $script @installArgs
} finally {
    if ($realInstallBefore -cne ((Get-RealInstallState) -join [Environment]::NewLine)) {
        throw 'The installer changed the real .jevguard directory.'
    }
    if ($userPathBefore -cne [Environment]::GetEnvironmentVariable('Path', 'User')) {
        throw 'The installer changed the real user PATH.'
    }
}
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

// hostCrashRetries bounds how often a run is repeated because the PowerShell
// host itself crashed. pwsh on macOS CI runners occasionally dies with
// SIGSEGV before or while running the script; no script error causes that.
const hostCrashRetries = 2

func (p *psInstaller) run(t *testing.T, sc scenario) result {
	t.Helper()
	for attempt := 0; ; attempt++ {
		res := p.runOnce(t, sc)
		var exitErr *exec.ExitError
		if attempt == hostCrashRetries || !errors.As(res.err, &exitErr) || exitErr.ProcessState.String() != "signal: segmentation fault" {
			return res
		}
		t.Logf("%s crashed (%v); running the scenario again in a fresh directory:\n%s", p.exe, res.err, res.output)
	}
}

func (p *psInstaller) runOnce(t *testing.T, sc scenario) result {
	t.Helper()
	base := t.TempDir()
	fixtures := filepath.Join(base, "fixtures")
	work := filepath.Join(base, "work")
	logPath := filepath.Join(base, "log")
	harness := filepath.Join(base, "harness.ps1")
	home := filepath.Join(base, "home")
	for _, dir := range []string{fixtures, work, home} {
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
	realHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = scrubbedEnv()
	// Let each shell construct its own module path. Running under pwsh can otherwise
	// make powershell.exe discover incompatible PowerShell 7 modules through Go.
	for i, entry := range cmd.Env {
		name, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(name, "PSModulePath") {
			cmd.Env = append(cmd.Env[:i], cmd.Env[i+1:]...)
			break
		}
	}
	cmd.Env = append(cmd.Env,
		"HOME="+home,
		"USERPROFILE="+home,
		"FAKE_REAL_HOME="+realHome,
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
	if sc.psHideFileHash {
		cmd.Env = append(cmd.Env, "FAKE_HIDE_FILE_HASH=1")
	}
	if sc.psReplaceError != "" {
		cmd.Env = append(cmd.Env, "FAKE_REPLACE_ERROR="+sc.psReplaceError)
	}
	if sc.psVersionArg != "" {
		cmd.Env = append(cmd.Env, "FAKE_VERSION_ARG="+sc.psVersionArg)
	}
	for k, v := range sc.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "The installer changed the real ") {
		t.Fatalf("installer escaped the test environment:\n%s", out)
	}
	requests, builds := readLog(t, logPath)
	return result{err: err, output: string(out), requests: requests, builds: builds, installDir: installDir, target: target}
}

func TestInstallPs1VerifiesChecksumWithoutGetFileHash(t *testing.T) {
	t.Parallel()
	for _, in := range installers(t) {
		ps, ok := in.(*psInstaller)
		if !ok {
			continue
		}
		t.Run(ps.exe, func(t *testing.T) {
			t.Parallel()
			res := ps.run(t, scenario{
				releases:       goodRelease(ps, defaultRepo, "latest", releaseBinary),
				psHideFileHash: true,
			})
			requireSuccess(t, res)
			requireInstalled(t, ps, res, releaseBinary)
		})
	}
}

func TestInstallPs1HandlesReplacementFailure(t *testing.T) {
	t.Parallel()
	for _, in := range installers(t) {
		ps, ok := in.(*psInstaller)
		if !ok {
			continue
		}
		for _, code := range []string{"1175", "1176", "1177"} {
			t.Run(ps.exe+"/"+code, func(t *testing.T) {
				t.Parallel()
				old := []byte("old binary")
				res := ps.run(t, scenario{
					releases:       goodRelease(ps, defaultRepo, "latest", releaseBinary),
					existing:       old,
					psReplaceError: code,
				})
				if code != "1175" {
					requireSuccess(t, res)
					requireInstalled(t, ps, res, releaseBinary)
					return
				}
				requireFailure(t, res, "Simulated ReplaceFile")
				got, err := os.ReadFile(res.target)
				if err != nil || string(got) != string(old) {
					t.Fatalf("read preserved target: got %q, err %v", got, err)
				}
				staged := binaryWrites(res, ps.asset())
				if len(staged) != 1 {
					t.Fatalf("expected one staged binary, got %q", staged)
				}
				got, err = os.ReadFile(staged[0])
				if err != nil || string(got) != string(releaseBinary) {
					t.Fatalf("read preserved staged binary: got %q, err %v", got, err)
				}
			})
		}
	}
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
