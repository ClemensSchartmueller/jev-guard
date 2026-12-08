//go:build linux && !android && (!cgo || osusergo)

package accountprofile

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// getentPaths are fixed absolute paths, so PATH cannot choose the binary.
var getentPaths = []string{"/usr/bin/getent", "/bin/getent"}

// getentTimeout bounds a slow or unreachable directory service.
var getentTimeout = 500 * time.Millisecond

// In pure-Go Linux builds, user.Current can synthesize an account from the
// environment. user.LookupId can return that same cached account. Read the
// local account database directly, with NSS as a fallback. A local entry wins
// even where nsswitch.conf orders another source first; either way an
// unresolved home fails closed.
func accountHome() string {
	var passwd io.Reader
	if file, err := os.Open("/etc/passwd"); err == nil {
		defer file.Close()
		passwd = file
	}
	return lookupLinuxAccountHome(passwd, strconv.Itoa(os.Getuid()), runGetentPasswd)
}

func lookupLinuxAccountHome(passwd io.Reader, uid string, getent func(context.Context, string) ([]byte, error)) string {
	if passwd != nil {
		if home, found := homeFromPasswd(passwd, uid); found {
			return home
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), getentTimeout)
	defer cancel()
	output, err := getent(ctx, uid)
	if err != nil || ctx.Err() != nil {
		return ""
	}
	line := bytes.TrimSuffix(output, []byte("\n"))
	if bytes.IndexByte(line, '\n') >= 0 {
		return ""
	}
	home, _ := homeFromPasswd(bytes.NewReader(line), uid)
	return home
}

func runGetentPasswd(ctx context.Context, uid string) ([]byte, error) {
	return runGetentFrom(ctx, getentPaths, uid)
}

// runGetentFrom tries each path in order and stops at the first one that exists.
func runGetentFrom(ctx context.Context, paths []string, uid string) ([]byte, error) {
	var err error
	for _, path := range paths {
		var output []byte
		output, err = getentCommand(ctx, path, uid).Output()
		if !os.IsNotExist(err) {
			return output, err
		}
	}
	return nil, err
}

// getentCommand runs getent with a minimal environment: nothing from the hook
// process (PATH, HOME, loader or resolver variables) reaches it.
func getentCommand(ctx context.Context, path, uid string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, "passwd", uid)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = 50 * time.Millisecond
	return cmd
}

func homeFromPasswd(passwd io.Reader, uid string) (home string, found bool) {
	scanner := bufio.NewScanner(passwd)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 7)
		if len(fields) == 7 && fields[0] != "" && fields[0][0] != '+' && fields[0][0] != '-' && fields[2] == uid {
			return fields[5], true
		}
	}
	return "", false
}
