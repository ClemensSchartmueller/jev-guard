//go:build !unix && !windows

package auditlog

import "os"

type rotationDir struct{}

func pinRotationDir(string) (rotationDir, error) { return rotationDir{}, nil }
func (rotationDir) close()                       {}
func (rotationDir) open(path string, create bool) (*os.File, os.FileInfo, error) {
	return open(path, create)
}
