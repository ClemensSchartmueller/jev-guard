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

// In pure-Go Linux builds, user.Current can synthesize an account from the
// environment. user.LookupId can return that same cached account. Read the
// local account database directly, with NSS as a fallback.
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

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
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
	var err error
	for _, path := range []string{"/usr/bin/getent", "/bin/getent"} {
		cmd := exec.CommandContext(ctx, path, "passwd", uid)
		cmd.Dir = "/"
		cmd.Env = []string{"LC_ALL=C"}
		cmd.WaitDelay = 50 * time.Millisecond
		var output []byte
		output, err = cmd.Output()
		if !os.IsNotExist(err) {
			return output, err
		}
	}
	return nil, err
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
