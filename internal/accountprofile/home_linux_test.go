//go:build linux && !android && (!cgo || osusergo)

package accountprofile

import (
	"strings"
	"testing"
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
			if got := homeFromPasswd(strings.NewReader(passwd), tt.uid); got != tt.want {
				t.Fatalf("home for UID %s = %q, want %q", tt.uid, got, tt.want)
			}
		})
	}
}
