// Package installscripts holds the fixture tests for the repository's install.sh and
// install.ps1. The scripts run for real against local fixture releases: on Unix, a fake curl on
// a restricted PATH serves them; for PowerShell, a stub Invoke-WebRequest does. The tests
// assert what a user can observe: the exit status, the URLs requested, and what ends up in the
// install directory.
package installscripts
