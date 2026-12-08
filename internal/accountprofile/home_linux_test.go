//go:build linux && !android && (!cgo || osusergo)

package accountprofile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHomeFromPasswd(t *testing.T) {
	const passwd = "# comment:x:1001:1001::/comment:/bin/sh\n" +
		"root:x:0:0::/root:/bin/sh\n" +
		"+remote:x:1001:1001::/remote:/bin/sh\n" +
		"local:x:1001:1001::/home/local:/bin/sh\n" +
		"empty:x:1002:1002:::/bin/sh\n"
	for _, tt := range []struct {
		name string
		uid  string
		want string
	}{
		{name: "local account", uid: "1001", want: "/home/local"},
		{name: "account missing", uid: "2000", want: ""},
		{name: "home missing", uid: "1002", want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, _ := homeFromPasswd(strings.NewReader(passwd), tt.uid); got != tt.want {
				t.Fatalf("home for UID %s = %q, want %q", tt.uid, got, tt.want)
			}
		})
	}
}

func TestLookupLinuxAccountHomeFromNSS(t *testing.T) {
	passwd := strings.NewReader("root:x:0:0::/root:/bin/sh\n")
	getent := func(_ context.Context, uid string) ([]byte, error) {
		if uid != "1001" {
			t.Fatalf("getent requested UID %q, want 1001", uid)
		}
		return []byte("remote:x:1001:1001::/home/remote:/bin/sh\n"), nil
	}
	if got := lookupLinuxAccountHome(passwd, "1001", getent); got != "/home/remote" {
		t.Fatalf("home = %q, want /home/remote", got)
	}
}

func TestLookupLinuxAccountHomePrefersPasswd(t *testing.T) {
	const passwd = "local:x:1001:1001::/home/local:/bin/sh\n" +
		"empty:x:1002:1002:::/bin/sh\n"
	getent := func(_ context.Context, uid string) ([]byte, error) {
		t.Fatalf("getent called for local UID %s", uid)
		return nil, nil
	}
	if got := lookupLinuxAccountHome(strings.NewReader(passwd), "1001", getent); got != "/home/local" {
		t.Fatalf("home = %q, want /home/local", got)
	}
	if got := lookupLinuxAccountHome(strings.NewReader(passwd), "1002", getent); got != "" {
		t.Fatalf("home = %q, want empty home", got)
	}
}

func TestLookupLinuxAccountHomeRejectsInvalidNSSResult(t *testing.T) {
	const record = "remote:x:1001:1001::/home/remote:/bin/sh\n"
	for _, tt := range []struct {
		name   string
		output string
		err    error
	}{
		{name: "wrong UID", output: "other:x:1002:1002::/home/other:/bin/sh\n"},
		{name: "malformed record", output: "not a passwd record\n"},
		{name: "include entry", output: "+remote:x:1001:1001::/home/remote:/bin/sh\n"},
		{name: "exclude entry", output: "-remote:x:1001:1001::/home/remote:/bin/sh\n"},
		{name: "multiple lines", output: record + record},
		{name: "command failed", output: record, err: errors.New("getent failed")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			getent := func(context.Context, string) ([]byte, error) {
				return []byte(tt.output), tt.err
			}
			if got := lookupLinuxAccountHome(strings.NewReader(""), "1001", getent); got != "" {
				t.Fatalf("home = %q, want empty home", got)
			}
		})
	}
}

func TestLookupLinuxAccountHomeTimesOutNSS(t *testing.T) {
	orig := getentTimeout
	getentTimeout = 20 * time.Millisecond
	t.Cleanup(func() { getentTimeout = orig })
	getent := func(ctx context.Context, _ string) ([]byte, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("getent has no deadline")
		}
		<-ctx.Done()
		return []byte("remote:x:1001:1001::/home/remote:/bin/sh\n"), nil
	}
	if got := lookupLinuxAccountHome(strings.NewReader(""), "1001", getent); got != "" {
		t.Fatalf("home = %q, want empty home after timeout", got)
	}
}

func TestGetentPathsAreFixedAndAbsolute(t *testing.T) {
	if len(getentPaths) == 0 {
		t.Fatal("no getent paths")
	}
	for _, path := range getentPaths {
		if !filepath.IsAbs(path) {
			t.Errorf("getent path %q is not absolute", path)
		}
	}
}

func TestGetentRunsWithMinimalEnvironment(t *testing.T) {
	pathDir := t.TempDir()
	t.Setenv("PATH", pathDir)
	t.Setenv("HOME", "/home/agent-controlled")
	t.Setenv("JEV_GUARD_HOME", "/tmp/agent-controlled")
	dir := t.TempDir()
	script := filepath.Join(dir, "getent")
	body := "#!/bin/sh\necho \"$LC_ALL|$HOME|$JEV_GUARD_HOME|$(pwd)|$1 $2|$PATH\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	output, err := runGetentFrom(context.Background(), []string{missing, script}, "1001")
	if err != nil {
		t.Fatal(err)
	}
	// The shell may supply its own default PATH; the hook's PATH must not reach it.
	got := string(output)
	if want := "C|||/|passwd 1001|"; !strings.HasPrefix(got, want) || strings.Contains(got, pathDir) {
		t.Fatalf("getent saw %q, want prefix %q and no inherited PATH", got, want)
	}
}

func TestGetentMissingBinariesGiveNoHome(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}
	getent := func(ctx context.Context, uid string) ([]byte, error) { return runGetentFrom(ctx, paths, uid) }
	if got := lookupLinuxAccountHome(strings.NewReader(""), "1001", getent); got != "" {
		t.Fatalf("home = %q, want empty home", got)
	}
}
