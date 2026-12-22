//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The runner: wc run -mode rt|lowil|psec -root DIR [-root DIR]... (-raw CMDLINE | -- exe args...)
// It never falls back: any setup error means the command does not start (exit 97).
func runMain(args []string) int {
	var mode, raw string
	var roots []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-mode":
			i++
			mode = args[i]
		case "-root":
			i++
			roots = append(roots, args[i])
		case "-raw":
			i++
			raw = args[i]
		case "--":
			raw = windows.ComposeCommandLine(args[i+1:])
			i = len(args)
		}
	}
	if mode == "" || raw == "" || len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "runner: need -mode, -root and a command")
		return 97
	}
	code, err := contain(mode, roots, raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "runner: command not started: %v\n", err)
		return 97
	}
	return int(code)
}

func contain(mode string, roots []string, cmdline string) (uint32, error) {
	var token windows.Token
	var env windows.Handle
	var err error
	switch mode {
	case "rt":
		token, err = restrictedToken(roots)
	case "lowil":
		token, err = lowToken()
	case "psec":
		env, err = securityEnvironment(roots)
	default:
		err = fmt.Errorf("unknown mode %q", mode)
	}
	if err != nil {
		return 0, err
	}
	if env != 0 {
		defer closeSecurityEnvironment(env)
	}
	return spawn(token, env, cmdline)
}

func spawn(token windows.Token, env windows.Handle, cmdline string) (uint32, error) {
	var hs []windows.Handle
	for _, id := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		h, _ := windows.GetStdHandle(id)
		var d windows.Handle
		me := windows.CurrentProcess()
		if h == 0 || windows.DuplicateHandle(me, h, me, &d, 0, true, windows.DUPLICATE_SAME_ACCESS) != nil {
			sa := windows.SecurityAttributes{InheritHandle: 1}
			sa.Length = uint32(unsafe.Sizeof(sa))
			d, _ = windows.CreateFile(windows.StringToUTF16Ptr("NUL"), windows.GENERIC_READ|windows.GENERIC_WRITE, 3, &sa, windows.OPEN_EXISTING, 0, 0)
		}
		hs = append(hs, d)
	}
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return 0, err
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&hs[0]), uintptr(len(hs))*unsafe.Sizeof(hs[0])); err != nil {
		return 0, fmt.Errorf("handle list: %w", err)
	}
	if env != 0 {
		if err := al.Update(procThreadAttributeSecurityEnvironment, unsafe.Pointer(&env), unsafe.Sizeof(env)); err != nil {
			return 0, fmt.Errorf("security environment attribute: %w", err)
		}
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = hs[0], hs[1], hs[2]
	var pi windows.ProcessInformation
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		return 0, err
	}
	// Without an explicit block, a security environment gives the child the user's default variables instead of ours.
	var block []uint16
	for _, kv := range os.Environ() {
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			return 0, err
		}
		block = append(block, u...)
	}
	block = append(block, 0)
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT)
	if token != 0 {
		err = windows.CreateProcessAsUser(token, nil, cl, nil, nil, true, flags, &block[0], nil, &si.StartupInfo, &pi)
	} else {
		err = windows.CreateProcess(nil, cl, nil, nil, true, flags, &block[0], nil, &si.StartupInfo, &pi)
	}
	if err != nil {
		return 0, fmt.Errorf("create process: %w", err)
	}
	for _, h := range hs {
		windows.CloseHandle(h)
	}
	windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	var code uint32
	windows.GetExitCodeProcess(pi.Process, &code)
	return code, nil
}

func ownToken() (windows.Token, error) {
	var t windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &t)
	return t, err
}

func hostInfo() string {
	v := windows.RtlGetVersion()
	kind := map[bool]string{true: "client", false: "server"}[v.ProductType == 1]
	return fmt.Sprintf("windows %d.%d.%d.%s %s", v.MajorVersion, v.MinorVersion, v.BuildNumber, ubr(), kind)
}

func ubr() string {
	var k windows.Handle
	if windows.RegOpenKeyEx(windows.HKEY_LOCAL_MACHINE, windows.StringToUTF16Ptr(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`), 0, windows.KEY_READ, &k) != nil {
		return "?"
	}
	var u, typ uint32
	n := uint32(4)
	windows.RegQueryValueEx(k, windows.StringToUTF16Ptr("UBR"), nil, &typ, (*byte)(unsafe.Pointer(&u)), &n)
	return fmt.Sprint(u)
}

func tokenInfo() string {
	t := windows.GetCurrentProcessToken()
	u, _ := t.GetTokenUser()
	acct, _, _, _ := u.User.Sid.LookupAccount("")
	var sess, elev, app, n uint32
	windows.GetTokenInformation(t, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sess)), 4, &n)
	windows.GetTokenInformation(t, windows.TokenElevation, (*byte)(unsafe.Pointer(&elev)), 4, &n)
	windows.GetTokenInformation(t, 29 /* TokenIsAppContainer */, (*byte)(unsafe.Pointer(&app)), 4, &n)
	restr, _ := t.IsRestricted()
	admin, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	isAdmin, _ := windows.Token(0).IsMember(admin)
	return fmt.Sprintf("user=%s elevated=%d admin=%v integrity=%s restricted=%v appcontainer=%d session=%d", acct, elev, isAdmin, integrity(t), restr, app, sess)
}

func integrity(t windows.Token) string {
	var n uint32
	windows.GetTokenInformation(t, windows.TokenIntegrityLevel, nil, 0, &n)
	b := make([]byte, n)
	if windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &b[0], n, &n) != nil {
		return "?"
	}
	s := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid.String()
	switch strings.TrimPrefix(s, "S-1-16-") {
	case "4096":
		return "low"
	case "8192":
		return "medium"
	case "12288":
		return "high"
	}
	return s
}
