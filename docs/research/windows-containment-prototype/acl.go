//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func cmdLine(raw string) *syscall.SysProcAttr { return &syscall.SysProcAttr{CmdLine: raw} }

func sddl(p string) string {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|labelSecurityInformation)
	if err != nil {
		return "ERR " + err.Error()
	}
	return sd.String()
}

// acl-add|acl-remove <rt|lowil> <root>
func aclMain(op string, a []string) int {
	t0 := time.Now()
	f := aclRoot
	if a[0] == "lowil" {
		f = labelRoot
	}
	err := f(a[1], op == "acl-add")
	fmt.Printf("%s %s: %.2fs err=%v\n", op, a[0], time.Since(t0).Seconds(), err)
	if err != nil {
		return 1
	}
	return 0
}

// acl-snap <root> <file>: permissions of every file and folder, one per line
func snapMain(a []string) int {
	t0 := time.Now()
	var paths []string
	filepath.WalkDir(a[0], func(p string, d os.DirEntry, err error) error { paths = append(paths, p); return nil })
	lines := make([]string, len(paths))
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < len(paths); i += 4 {
				lines[i] = paths[i] + "\t" + sddl(paths[i])
			}
		}()
	}
	wg.Wait()
	check(os.WriteFile(a[1], []byte(strings.Join(lines, "\n")), 0o644))
	fmt.Printf("snapshot: %d entries, %.1fs\n", len(paths), time.Since(t0).Seconds())
	return 0
}

// acl-diff <before> <after> [marker]: how many entries differ, and how many carry the marker
func diffMain(a []string) int {
	read := func(p string) map[string]string {
		f, err := os.Open(p)
		check(err)
		defer f.Close()
		m := map[string]string{}
		s := bufio.NewScanner(f)
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			k, v, _ := strings.Cut(s.Text(), "\t")
			m[k] = v
		}
		return m
	}
	b, c := read(a[0]), read(a[1])
	diff, marked := 0, 0
	var ex []string
	for k, v := range c {
		if len(a) > 2 && strings.Contains(v, a[2]) {
			marked++
		}
		if b[k] != v {
			diff++
			if strings.Contains(k, "special") || len(ex) < 2 {
				ex = append(ex, fmt.Sprintf("  %s\n    before %s\n    after  %s", k, b[k], v))
			}
		}
	}
	sort.Strings(ex)
	fmt.Printf("compare: %d entries, %d differ, %d carry the marker\n%s\n", len(c), diff, marked, strings.Join(ex[:min(len(ex), 8)], "\n"))
	return 0
}

// mkrepo <dir> <files>: plus a few files whose permissions are not plain inherited ones
func mkrepoMain(a []string) int {
	t0 := time.Now()
	var n int
	fmt.Sscan(a[1], &n)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < n; i += 8 {
				d := filepath.Join(a[0], fmt.Sprintf(`d%02d\e%02d`, i/2500, i/50%50))
				os.MkdirAll(d, 0o755)
				os.WriteFile(filepath.Join(d, fmt.Sprintf("f%06d.txt", i)), []byte("content"), 0o644)
			}
		}()
	}
	wg.Wait()
	sp := filepath.Join(a[0], "special")
	other := a[0] + "-elsewhere"
	os.MkdirAll(sp, 0o755)
	os.MkdirAll(filepath.Join(other, "moved"), 0o755)
	exec.Command("icacls", other, "/grant", "*S-1-5-32-546:(OI)(CI)R").Run() // Guests, only to tell the entry apart
	for _, f := range []string{"plain", "explicit", "protected"} {
		os.WriteFile(filepath.Join(sp, f), []byte(f), 0o644)
	}
	os.WriteFile(filepath.Join(other, "moved", "file"), []byte("m"), 0o644)
	exec.Command("icacls", filepath.Join(sp, "explicit"), "/grant", "*S-1-5-32-546:R").Run()
	exec.Command("icacls", filepath.Join(sp, "protected"), "/inheritance:d").Run()
	check(os.Rename(filepath.Join(other, "moved"), filepath.Join(sp, "moved"))) // keeps the permissions of the folder it came from
	fmt.Printf("mkrepo: %d files, %.1fs\n", n, time.Since(t0).Seconds())
	return 0
}

// latency <base>: start "cmd /c exit" 40 times per mode
func latencyMain(a []string) int {
	self, _ := os.Executable()
	for _, m := range []string{"control", "rt", "lowil", "psec"} {
		root, tmp, _, err := fixture(m, filepath.Join(a[0], "latency-"+m))
		if err != nil {
			fmt.Println(m, err)
			continue
		}
		raw := `"` + os.Getenv("SystemRoot") + `\System32\cmd.exe" /d /c exit 0`
		var d []time.Duration
		var last error
		for i := 0; i < 40; i++ {
			t0 := time.Now()
			_, last = command(self, m, root, tmp, raw)
			d = append(d, time.Since(t0))
		}
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		fmt.Printf("latency %-8s median %v  p90 %v  last err=%v\n", m, d[20].Round(time.Millisecond/10), d[36].Round(time.Millisecond/10), last)
	}
	return 0
}

// asuser <user> <password> <cwd> <cmdline>: start a command as another local user without elevation, and wait
func asUserMain(a []string) int {
	proc := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithLogonW")
	p := func(s string) uintptr { return uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s))) }
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	r, _, e := proc.Call(p(a[0]), p("."), p(a[1]), 1, 0, p(a[3]), windows.CREATE_NO_WINDOW, 0, p(a[2]), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if r == 0 {
		fmt.Println("CreateProcessWithLogonW:", e)
		return 1
	}
	windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	var c uint32
	windows.GetExitCodeProcess(pi.Process, &c)
	return int(c)
}

// leak <base> <count>: kernel paged pool before and after many contained commands (microsoft/mxc issues 1487 and 1912)
func leakMain(a []string) int {
	proc := windows.NewLazySystemDLL("psapi.dll").NewProc("GetPerformanceInfo")
	pool := func() float64 {
		var p struct {
			cb                                                                                                                       uint32
			commitTotal, commitLimit, commitPeak, physTotal, physAvail, sysCache, kernelTotal, kernelPaged, kernelNonpaged, pageSize uintptr
			handles, processes, threads                                                                                              uint32
		}
		p.cb = uint32(unsafe.Sizeof(p))
		proc.Call(uintptr(unsafe.Pointer(&p)), uintptr(p.cb))
		return float64(p.kernelPaged*p.pageSize) / 1024
	}
	self, _ := os.Executable()
	var n int
	fmt.Sscan(a[1], &n)
	for _, m := range []string{"control", "psec", "control", "psec"} {
		root, tmp, _, err := fixture(m, filepath.Join(a[0], "leak-"+m))
		check(err)
		raw := `"` + os.Getenv("SystemRoot") + `\System32\cmd.exe" /d /c echo x> f& type f & del f`
		before := pool()
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < n; i += 4 {
					command(self, m, root, tmp, raw)
				}
			}()
		}
		wg.Wait()
		time.Sleep(3 * time.Second)
		after := pool()
		fmt.Printf("paged pool %-8s %d commands: %.0f KB -> %.0f KB, %.1f KB per command\n", m, n, before, after, (after-before)/float64(n))
	}
	return 0
}

// starts <base> <count> <parallel>: how often a contained command fails to start, and whether trying again at once helps
func startsMain(a []string) int {
	var n, par int
	fmt.Sscan(a[1], &n)
	fmt.Sscan(a[2], &par)
	root := filepath.Join(a[0], "root")
	check(os.MkdirAll(root, 0o755))
	self, _ := os.Executable()
	var mu sync.Mutex
	failed, kinds := make([]int, 4), map[string]int{} // failed[k]: commands that failed k+1 times in a row
	var wg sync.WaitGroup
	begin := time.Now()
	for w := 0; w < par; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < n; i += par {
				for try := 0; try < 4; try++ {
					c := exec.Command(self, "run", "-mode", "psec", "-root", root, "-raw", "cmd /d /c echo STARTED")
					c.Dir = root
					b, err := c.CombinedOutput()
					if err == nil && strings.Contains(string(b), "STARTED") {
						break
					}
					mu.Lock()
					failed[try]++
					kinds[strings.TrimSpace(string(b))]++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	fmt.Printf("starts: user=%s count=%d at-once=%d failed-first=%d failed-twice=%d failed-3=%d failed-4=%d in %.1fs %v\n", os.Getenv("USERNAME"), n, par, failed[0], failed[1], failed[2], failed[3], time.Since(begin).Seconds(), kinds)
	return 0
}
