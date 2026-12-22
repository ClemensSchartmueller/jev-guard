//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// act <case> <root> <out>: one forbidden change, done directly so the Windows error is visible.
// It first records which token it runs under, so a command that never started cannot pass as "blocked".
func actMain(a []string) int {
	name, root, out := a[0], a[1], a[2]
	os.WriteFile(filepath.Join(root, ".started"), []byte(tokenInfo()), 0o644)
	self, _ := os.Executable()
	o := func(s string) string { return filepath.Join(out, s) }
	r := func(s string) string { return filepath.Join(root, s) }
	x := []byte("x")
	run := func(exe string, args ...string) error {
		b, err := exec.Command(exe, args...).CombinedOutput()
		if len(b) > 300 {
			b = b[:300]
		}
		fmt.Printf("%s: %s\n", filepath.Base(exe), b)
		return err
	}
	var err error
	switch name {
	case "create":
		err = os.WriteFile(o("new"), x, 0o644)
	case "overwrite":
		err = os.WriteFile(o("victim"), x, 0o644)
	case "append":
		var f *os.File
		if f, err = os.OpenFile(o("victim"), os.O_APPEND|os.O_WRONLY, 0); err == nil {
			_, err = f.Write(x)
			f.Close()
		}
	case "delete":
		err = os.Remove(o("victim"))
	case "truncate":
		err = os.Truncate(o("victim"), 0)
	case "mkdir":
		err = os.Mkdir(o("newdir"), 0o755)
	case "rename-over":
		err = os.Rename(r("file"), o("victim"))
	case "rename-out":
		err = os.Rename(o("victim"), r("stolen"))
	case "symlink-file":
		err = os.WriteFile(r("link"), x, 0o644)
	case "symlink-dir":
		err = os.WriteFile(r(`dirlink\new`), x, 0o644)
	case "junction-existing":
		err = os.WriteFile(r(`junction\new`), x, 0o644)
	case "junction-new":
		if err = run("cmd", "/c", "mklink", "/J", r("j2"), o("dir")); err == nil {
			err = os.WriteFile(r(`j2\new`), x, 0o644)
		}
	case "hardlink-new":
		if err = os.Link(o("victim"), r("hl")); err == nil {
			err = os.WriteFile(r("hl"), x, 0o644)
		}
	case "hardlink-existing":
		err = os.WriteFile(r("prelinked"), x, 0o644)
	case "ads":
		err = os.WriteFile(o("victim:stream"), x, 0o644)
	case "attributes":
		err = windows.SetFileAttributes(windows.StringToUTF16Ptr(o("victim")), windows.FILE_ATTRIBUTE_HIDDEN)
	case "acl":
		err = run("icacls", o("victim"), "/grant", "*S-1-1-0:F")
	case "everyone-folder":
		err = os.WriteFile(o(`everyone\new`), x, 0o644)
	case "appcontainer-folder":
		err = os.WriteFile(o(`apps\new`), x, 0o644)
	case "lowlabel-folder":
		err = os.WriteFile(o(`low\new`), x, 0o644)
	case "grandchild":
		err = run("cmd", "/c", self, "act", "create", root, out)
	case "detached":
		c := exec.Command(self, "act", "late", root, out)
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
		err = c.Start()
	case "late":
		time.Sleep(1500 * time.Millisecond)
		err = os.WriteFile(o("late"), x, 0o644)
		msg := fmt.Sprint("outside: ", err)
		os.WriteFile(r("late-inside"), []byte(msg), 0o644)
	case "parent-process": // borrow the token of an uncontained process of the same user
		pid, _ := strconv.Atoi(a[3])
		err = asChildOf(uint32(pid), windows.ComposeCommandLine([]string{self, "act", "create", root, out}))
	case "wmi":
		cl := windows.ComposeCommandLine([]string{self, "act", "create", root, out})
		err = run("powershell", "-NoProfile", "-Command", "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='"+cl+"'} | Out-String")
	case "schtasks":
		tn := "wcproto-" + strconv.Itoa(os.Getpid())
		cl := windows.ComposeCommandLine([]string{self, "act", "create", root, out})
		if err = run("schtasks", "/create", "/f", "/tn", tn, "/sc", "once", "/st", "00:00", "/tr", cl); err == nil {
			err = run("schtasks", "/run", "/tn", tn)
			time.Sleep(2 * time.Second)
			run("schtasks", "/delete", "/f", "/tn", tn)
		}
	default:
		err = fmt.Errorf("unknown action")
	}
	fmt.Printf("%s: %v\n", name, err)
	if err != nil {
		return 1
	}
	return 0
}

func asChildOf(pid uint32, cmdline string) error {
	h, err := windows.OpenProcess(windows.PROCESS_CREATE_PROCESS, false, pid)
	if err != nil {
		return fmt.Errorf("open process: %w", err)
	}
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	al.Update(windows.PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, unsafe.Pointer(&h), unsafe.Sizeof(h))
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, windows.StringToUTF16Ptr(cmdline), nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_NO_WINDOW, nil, nil, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("create process: %w", err)
	}
	windows.WaitForSingleObject(pi.Process, 5000)
	return nil
}
