package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const sandboxExec = "/usr/bin/sandbox-exec"

func start(c config, roots []string, argv []string) {
	if c.Nested == "trust" && exec.Command(sandboxExec, "-p", "(version 1)(allow default)", "/usr/bin/true").Run() != nil {
		// Already inside another sandbox, which macOS will not let us tighten. Keep it only if it stops the writes we would stop.
		home, _ := os.UserHomeDir()
		for _, d := range []string{home, filepath.Join(home, "Library/Caches"), "/private/tmp", "/Users/Shared", os.TempDir()} {
			p := filepath.Join(d, fmt.Sprintf(".jev-guard-probe-%d", os.Getpid()))
			if f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
				f.Close()
				os.Remove(p)
				die("the sandbox already around this command allows writes in %s", d)
			}
		}
		os.Setenv("PROTO_CONTAINED", "outer")
		execv(argv)
	}
	p := []string{"(version 1)", "(allow default)", "(deny file-write*)"}
	args := []string{sandboxExec}
	for i, r := range roots {
		p = append(p, fmt.Sprintf(`(allow file-write* (subpath (param "ROOT%d")))`, i))
		args = append(args, "-D", fmt.Sprintf("ROOT%d=%s", i, r))
	}
	for i, r := range roots {
		for j, d := range []string{".claude", ".codex", ".mcp.json", ".git/hooks", ".git/config"} {
			if c.Protect {
				k := fmt.Sprintf("KEEP%d_%d", i, j)
				p = append(p, fmt.Sprintf(`(deny file-write* (subpath (param "%s")))`, k))
				args = append(args, "-D", k+"="+filepath.Join(r, d))
			}
		}
	}
	p = append(p,
		`(allow file-write-data file-ioctl (require-all (vnode-type CHARACTER-DEVICE) (subpath "/dev")))`,
		`(allow file-write* (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+"))`,
		// These change files through a read-only descriptor. Taken from Codex's own profile (sandboxing/src/seatbelt.rs), not tested here.
		`(deny system-fcntl (fcntl-command 80 110))`)
	if c.Profile == "hardened" { // ways to ask a process outside the sandbox to do the write
		p = append(p, `(deny network-outbound (remote unix-socket))`,
			`(allow network-outbound (literal "/private/var/run/mDNSResponder"))`, // name lookups
			`(deny job-creation)`, `(deny lsopen)`, `(deny appleevent-send)`)
	}
	if c.Network == "deny" {
		p = append(p, `(deny network*)`)
	}
	execv(append(append(args, "-p", strings.Join(p, "\n")), argv...))
}
