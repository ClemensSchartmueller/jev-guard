//go:build linux && !android && (!cgo || osusergo)

package accountprofile

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

// In pure-Go Linux builds, user.Current can synthesize an account from the
// environment. user.LookupId can return that same cached account. Read the
// local account database directly and cache its result for this process.
var accountHome = sync.OnceValue(func() string {
	passwd, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer passwd.Close()
	return homeFromPasswd(passwd, strconv.Itoa(os.Getuid()))
})

func homeFromPasswd(passwd io.Reader, uid string) string {
	scanner := bufio.NewScanner(passwd)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 7)
		if len(fields) == 7 && fields[0] != "" && fields[0][0] != '+' && fields[0][0] != '-' && fields[2] == uid {
			return fields[5]
		}
	}
	return ""
}
