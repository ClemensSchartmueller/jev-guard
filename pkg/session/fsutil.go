package session

import "jev-guard/internal/fsutil"

// Package-local bindings to shared filesystem and lock helpers in internal/fsutil.
var (
	openSharedFile     = fsutil.OpenSharedFile
	readSharedFile     = fsutil.ReadSharedFile
	replaceFile        = fsutil.ReplaceFile
	isTransientFSError = fsutil.IsTransientFSError
	tryLockFile        = fsutil.TryLockFile
	unlockFile         = fsutil.UnlockFile
	touchLockFile      = fsutil.TouchLockFile
	removeLockedFile   = fsutil.RemoveLockedFile
)
