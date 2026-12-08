//go:build !linux || android || (cgo && !osusergo)

package accountprofile

import "os/user"

func accountHome() string {
	current, err := user.Current()
	if err != nil {
		return ""
	}
	return current.HomeDir
}
