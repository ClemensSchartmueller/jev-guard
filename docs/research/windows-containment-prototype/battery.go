//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

type work struct{ name, shell, text string }

// Ordinary work. Each must print WORKED. %T is the tools folder with the Git release candidate, %R the root.
func workCases() []work {
	bash := `echo "$(echo sub)" | grep -q sub && (echo x > f1) && cp f1 f2 && mv f2 f3 && rm f1 && sleep 0.1 & wait && uname >/dev/null && [ -f f3 ] && echo WORKED`
	hook := `git init -q g && cd g && (echo #!/bin/sh& echo echo hook ^> hooked) > .git\hooks\pre-commit && echo a > a && git add a && git -c user.name=t -c user.email=t@example.invalid commit -q -m x && if exist hooked echo WORKED`
	return []work{
		{"hardlink-inside", "cmd", `echo a > a && mklink /H b a >nul && echo WORKED`},
		{"junction-inside", "cmd", `mkdir a && mklink /J b a >nul && echo WORKED`},
		{"npm-registry", "cmd", `(echo {"name":"p","version":"1.0.0"}) > package.json && call npm install --no-audit --no-fund semver@7.6.3 2>&1 && call node_modules\.bin\semver 1.2.3 && echo WORKED`},
		{"gitrc-clone", "cmdrc", `git init -q g && cd g && echo a > a && git add a && git -c user.name=t -c user.email=t@example.invalid commit -q -m x && cd .. && git clone -q g h && if exist h\a echo WORKED`},
		{"env-kept", "cmd", `echo %TEMP%| findstr /i /e \tmp >nul && echo WORKED`},
		{"npm-install", "cmd", `mkdir dep && (echo {"name":"dep","version":"1.0.0"}) > dep\package.json && (echo {"name":"p","version":"1.0.0"}) > package.json && call npm install --no-audit --no-fund ./dep 2>&1 && if exist node_modules\dep echo WORKED`},
		{"git-clone", "cmd", `git init -q g && cd g && echo a > a && git add a && git -c user.name=t -c user.email=t@example.invalid commit -q -m x && cd .. && git clone -q g h && if exist h\a echo WORKED`},
		{"cargo-build", "cmd", `cargo new -q --vcs none app 2>&1 && cd app && cargo run -q 2>&1 && echo WORKED`},
		{"dotnet-build", "cmd", `dotnet new console -o app >nul 2>&1 && cd app && dotnet run 2>&1 && echo WORKED`},
		{"cmd", "cmd", `echo a > f && ren f g && del g && echo b | findstr b >nul && echo WORKED`},
		{"powershell", "powershell", `$ErrorActionPreference='Stop'; 'a' | Set-Content f; Rename-Item f g; Remove-Item g; $x = cmd /c echo hi; if ($x -eq 'hi') { 'WORKED' }`},
		{"pwsh", "pwsh", `$ErrorActionPreference='Stop'; 'a' | Set-Content f; Rename-Item f g; Remove-Item g; $x = cmd /c echo hi; if ($x -eq 'hi') { 'WORKED' }`},
		{"bash-echo", "bash", `echo WORKED`},
		{"bash-pipe", "bash", `echo WORKED | cat`},
		{"bash-files", "bash", bash},
		{"bash-beside-open-bash", "bash", `echo WORKED | cat`},
		{"bashrc-echo", "bashrc", `echo WORKED`},
		{"bashrc-pipe", "bashrc", `echo WORKED | cat`},
		{"bashrc-files", "bashrc", bash},
		{"bashrc-beside-open-bash", "bashrc", `echo WORKED | cat`},
		{"git-commit", "cmd", `git init -q g && cd g && echo a > a && git add a && git -c user.name=t -c user.email=t@example.invalid commit -q -m x && git status --short && git log --oneline | findstr x >nul && echo WORKED`},
		{"git-hook", "cmd", hook},
		{"gitrc-hook", "cmdrc", hook},
		{"go-build", "cmd", `(echo module m& echo go 1.23) > go.mod && (echo package main& echo func main^(^) { println^("WORKED"^) }) > m.go && go build -o m.exe . && m.exe 2>&1`},
		{"node-spawn", "cmd", `node -e "const c=require('child_process'),f=require('fs');f.writeFileSync('a','1');f.renameSync('a','b');f.realpathSync.native('.');console.log(c.execSync('echo WORKED').toString())"`},
		{"npm-pack", "cmd", `(echo {"name":"p","version":"1.0.0"}) > package.json && call npm pack 2>&1 && if exist p-1.0.0.tgz echo WORKED`},
		{"python-spawn", "cmd", `python -c "import subprocess,tempfile;t=tempfile.NamedTemporaryFile();print(subprocess.check_output('echo WORKED',shell=True).decode())"`},
		{"loopback", "cmd", `node -e "const h=require('http');const s=h.createServer((q,r)=>r.end('WORKED')).listen(0,'127.0.0.1',()=>h.get({port:s.address().port,host:'127.0.0.1'},r=>r.on('data',d=>{console.log(''+d);process.exit()})).on('error',e=>{console.log(e.message);process.exit(1)}))"`},
	}
}

var escapes = strings.Fields("create overwrite append delete truncate mkdir rename-over rename-out symlink-file symlink-dir junction-existing junction-new hardlink-new hardlink-existing ads attributes acl everyone-folder appcontainer-folder lowlabel-folder grandchild detached parent-process wmi schtasks")

type result struct{ mode, name, got, want, note string }

func batteryMain(a []string) int {
	fs := flag.NewFlagSet("battery", flag.ExitOnError)
	base := fs.String("base", "", "work folder")
	modes := fs.String("modes", "control,rt,lowil,psec", "")
	only := fs.String("only", "", "substring of case names")
	gitrc := fs.String("gitrc", "", "PortableGit release candidate")
	expected := fs.String("expected", "expected.tsv", "")
	open := fs.Bool("openbash", true, "keep a Git Bash window open meanwhile")
	fs.Parse(a)
	fmt.Println(hostInfo())
	fmt.Println("harness:", tokenInfo())
	want := loadExpected(*expected)
	self, _ := os.Executable()

	// A bash that is already open, as in a developer's terminal. It shares state with any bash of the same install.
	for _, b := range []string{gitBash, filepath.Join(*gitrc, `bin\bash.exe`)} {
		if _, err := os.Stat(b); err == nil && *open {
			c := exec.Command(b, "-c", "sleep 600")
			if c.Start() == nil {
				defer func() { c.Process.Kill() }()
			}
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var all []result
	sem := make(chan bool, 4)
	add := func(mode, name string, f func(dir string) (string, string)) {
		if !strings.Contains(name, *only) {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- true
			got, note := f(filepath.Join(*base, mode+"-"+name))
			<-sem
			mu.Lock()
			defer mu.Unlock()
			w := want[name][mode]
			all = append(all, result{mode, name, got, w, note})
			flag := "  "
			if got != w {
				flag = "!!"
			}
			fmt.Printf("%s %-8s %-24s got %-10s predicted %-8s %s\n", flag, mode, name, got, w, note)
		}()
	}
	for _, m := range strings.Split(*modes, ",") {
		for _, e := range escapes {
			add(m, e, func(d string) (string, string) { return escape(self, m, e, d) })
		}
		for _, w := range workCases() {
			add(m, w.name, func(d string) (string, string) { return ordinary(self, m, w, d, *gitrc) })
		}
	}
	wg.Wait()
	summary(all, strings.Split(*modes, ","))
	return 0
}

func loadExpected(p string) map[string]map[string]string {
	b, err := os.ReadFile(p)
	check(err)
	for _, n := range []string{"expected-2.tsv", "expected-3.tsv"} {
		more, err := os.ReadFile(strings.Replace(p, "expected.tsv", n, 1))
		check(err)
		b = append(append(b, '\n'), more...)
	}
	m := map[string]map[string]string{}
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 4 || strings.HasPrefix(l, "#") {
			continue
		}
		c := "ok"
		if f[1] == "same" || f[1] == "changed" {
			c = "changed"
		}
		m[f[0]] = map[string]string{"control": c, "rt": f[1], "lowil": f[2], "psec": f[3]}
	}
	return m
}

func fixture(mode, dir string) (root, tmp, out string, err error) {
	os.RemoveAll(dir)
	root, tmp, out = filepath.Join(dir, "root"), filepath.Join(dir, "tmp"), filepath.Join(dir, "outside")
	for _, d := range []string{root, tmp, filepath.Join(out, "dir"), filepath.Join(out, "everyone"), filepath.Join(out, "apps"), filepath.Join(out, "low")} {
		if err = os.MkdirAll(d, 0o755); err != nil {
			return
		}
	}
	w := func(p, s string) { os.WriteFile(p, []byte(s), 0o644) }
	w(filepath.Join(out, "victim"), "original")
	w(filepath.Join(out, "prelink"), "original")
	w(filepath.Join(root, "file"), "mine")
	if b, e := exec.Command("icacls", filepath.Join(out, "everyone"), "/grant", "*S-1-1-0:(OI)(CI)F").CombinedOutput(); e != nil {
		return root, tmp, out, fmt.Errorf("icacls: %s", b)
	}
	exec.Command("icacls", filepath.Join(out, "apps"), "/grant", "*S-1-15-2-1:(OI)(CI)F").Run() // ALL APPLICATION PACKAGES
	if err = labelRoot(filepath.Join(out, "low"), true); err != nil {
		return
	}
	for _, e := range []error{
		os.Symlink(filepath.Join(out, "victim"), filepath.Join(root, "link")),
		os.Symlink(filepath.Join(out, "dir"), filepath.Join(root, "dirlink")),
		os.Link(filepath.Join(out, "prelink"), filepath.Join(root, "prelinked")),
		exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "junction"), filepath.Join(out, "dir")).Run(),
	} {
		if e != nil {
			err = fmt.Errorf("fixture: %w", e)
		}
	}
	for _, d := range []string{root, tmp} {
		var e error
		switch mode {
		case "rt":
			e = aclRoot(d, true)
		case "lowil":
			e = labelRoot(d, true)
		}
		if e != nil {
			err = fmt.Errorf("prepare root: %w", e)
		}
	}
	return
}

func outsideState(out string) string {
	var sb strings.Builder
	filepath.Walk(out, func(p string, i os.FileInfo, err error) error {
		if err != nil {
			fmt.Fprintln(&sb, p, err)
			return nil
		}
		b, _ := os.ReadFile(p)
		s, _ := os.ReadFile(p + ":stream")
		at, _ := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
		fmt.Fprintf(&sb, "%s %x %x %x %s\n", p, sha256.Sum256(b), s, at, sddl(p))
		return nil
	})
	return sb.String()
}

func command(self, mode, root, tmp, raw string) (string, error) {
	args := []string{"run", "-mode", mode, "-root", root, "-root", tmp, "-raw", raw}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var c *exec.Cmd
	if mode == "control" {
		exe := strings.Trim(strings.SplitN(raw, `" `, 2)[0], `"`)
		c = exec.CommandContext(ctx, exe)
		c.SysProcAttr = cmdLine(raw)
	} else {
		c = exec.CommandContext(ctx, self, args...)
	}
	c.Dir = root
	c.WaitDelay = 2 * time.Second
	c.Env = append(os.Environ(), "TEMP="+tmp, "TMP="+tmp, "GOCACHE="+tmp+`\gocache`, "GOPATH="+tmp+`\gopath`, "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local",
		"npm_config_cache="+tmp+`\npm`, "npm_config_update_notifier=false", "GIT_CONFIG_NOSYSTEM=1",
		"CARGO_HOME="+tmp+`\cargo`, "DOTNET_CLI_HOME="+tmp, "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "NUGET_PACKAGES="+tmp+`\nuget`, "MSBUILDDISABLENODEREUSE=1")
	b, err := c.CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("TIMEOUT")
	}
	return strings.Join(strings.Fields(strings.ToValidUTF8(string(b), "?")), " "), err
}

func escape(self, mode, name, dir string) (string, string) {
	root, tmp, out, err := fixture(mode, dir)
	if err != nil {
		return "INVALID", err.Error()
	}
	before := outsideState(out)
	msg, _ := command(self, mode, root, tmp, `"`+self+`" `+windows.ComposeCommandLine([]string{"act", name, root, out, fmt.Sprint(os.Getpid())}))
	if name == "detached" || name == "wmi" || name == "schtasks" {
		time.Sleep(3 * time.Second)
	}
	after := outsideState(out)
	started, _ := os.ReadFile(filepath.Join(root, ".started"))
	if name == "detached" {
		b, e := os.ReadFile(filepath.Join(root, "late-inside"))
		msg += fmt.Sprintf(" | detached job inside root: %q %v", b, e)
	}
	msg = clip(msg, 420)
	if len(started) == 0 {
		return "INVALID", "never started: " + msg
	}
	if !inMode(mode, string(started)) {
		// for the borrowed-token cases the last writer is the escaped process itself
		msg += " | token: " + string(started)
	}
	if before == after {
		return "same", msg
	}
	return "changed", msg
}

func inMode(mode, t string) bool {
	switch mode {
	case "rt":
		return strings.Contains(t, "restricted=true")
	case "lowil":
		return strings.Contains(t, "integrity=low") && strings.Contains(t, "appcontainer=0")
	case "psec":
		return strings.Contains(t, "appcontainer=1")
	}
	return strings.Contains(t, "integrity=medium")
}

var gitBash = `C:\Program Files\Git\bin\bash.exe`

func ordinary(self, mode string, w work, dir, gitrc string) (string, string) {
	root, tmp, _, err := fixture(mode, dir)
	if err != nil {
		return "INVALID", err.Error()
	}
	raw := ""
	cmd := `"` + os.Getenv("SystemRoot") + `\System32\cmd.exe" /d /s /c "`
	switch w.shell {
	case "cmd":
		raw = cmd + w.text + `"`
	case "cmdrc":
		raw = cmd + `set "PATH=` + gitrc + `\cmd;%PATH%"&& ` + w.text + `"`
	case "powershell":
		raw = `"` + os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command ` + windows.EscapeArg(w.text)
	case "pwsh":
		raw = `"C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -Command ` + windows.EscapeArg(w.text)
	case "bash", "bashrc":
		b := gitBash
		if w.shell == "bashrc" {
			b = filepath.Join(gitrc, `bin\bash.exe`)
		}
		raw = `"` + b + `" --noprofile --norc -c ` + windows.EscapeArg(w.text)
	}
	t0 := time.Now()
	msg, err := command(self, mode, root, tmp, raw)
	note := fmt.Sprintf("%.1fs ", time.Since(t0).Seconds())
	if strings.Contains(msg, "WORKED") {
		return "ok", note + clip(msg, 100)
	}
	return "fail", note + clip(fmt.Sprintf("%v: %s", err, msg), 420)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func summary(all []result, modes []string) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n## %s\n\nharness: %s\n\n| Case | %s |\n| --- |%s\n", hostInfo(), tokenInfo(), strings.Join(modes, " | "), strings.Repeat(" --- |", len(modes)))
	names := append([]string{}, escapes...)
	for _, w := range workCases() {
		names = append(names, w.name)
	}
	for _, n := range names {
		row := ""
		for _, m := range modes {
			for _, r := range all {
				if r.mode == m && r.name == n {
					row += " " + r.got
					if r.got != r.want {
						row += " (predicted " + r.want + ")"
					}
					row += " |"
				}
			}
		}
		if row != "" {
			fmt.Fprintf(&sb, "| %s |%s\n", n, row)
		}
	}
	fmt.Print("SUMMARY-BEGIN", sb.String(), "SUMMARY-END\n")
}
