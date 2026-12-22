// Throwaway feasibility probe. Not product code. See ../../containment-runner-probes.md.
// usage: PROBE_ROOTS=/a:/b runner "<shell text>": restricts writes to the roots, then execs bash -c.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const writeRights = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
	unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
	unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
	unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER |
	unix.LANDLOCK_ACCESS_FS_TRUNCATE

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "runner: refused: "+f+"\n", a...); os.Exit(126) }

func main() {
	runtime.LockOSThread() // Landlock applies to the calling thread, which then execs
	abi, _, e := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 || abi < 3 {
		die("landlock ABI %d (%v)", abi, e)
	}
	attr := unix.LandlockRulesetAttr{Access_fs: writeRights}
	fd, _, e := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr.Access_fs), 0)
	if e != 0 {
		die("create_ruleset: %v", e)
	}
	allow := func(p string, rights uint64) {
		h, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			die("open %s: %v", p, err)
		}
		r := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(h)}
		if _, _, e := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&r)), 0, 0, 0); e != 0 {
			die("add_rule %s: %v", p, e)
		}
		unix.Close(h)
	}
	for _, r := range strings.Split(os.Getenv("PROBE_ROOTS"), ":") {
		allow(r, writeRights)
	}
	allow("/dev", unix.LANDLOCK_ACCESS_FS_WRITE_FILE|unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		die("no_new_privs: %v", err)
	}
	if _, _, e := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		die("restrict_self: %v", e)
	}
	os.Setenv("PROBE_CONTAINED", "1")
	die("exec: %v", syscall.Exec("/bin/bash", []string{"bash", "-c", os.Args[1]}, os.Environ()))
}
