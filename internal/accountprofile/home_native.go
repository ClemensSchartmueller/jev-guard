//go:build !linux || android || (cgo && !osusergo)

// On Darwin with osusergo and on BSD without cgo, os/user can fall back to
// $HOME. Do not add these release targets without a native account lookup.

package accountprofile

import "os/user"

func accountHome() string {
	current, err := user.Current()
	if err != nil {
		return ""
	}
	return current.HomeDir
}
