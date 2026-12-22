//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Option A2: low-integrity token. Windows refuses writes to anything not labelled low, whatever its permissions say.

const labelSecurityInformation = 0x10

func lowToken() (windows.Token, error) {
	base, err := ownToken()
	if err != nil {
		return 0, err
	}
	defer base.Close()
	var t windows.Token
	if err := windows.DuplicateTokenEx(base, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenPrimary, &t); err != nil {
		return 0, err
	}
	low, err := windows.StringToSid("S-1-16-4096")
	if err != nil {
		return 0, err
	}
	l := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	return t, windows.SetTokenInformation(t, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&l)), l.Size())
}

func labelRoot(root string, add bool) error {
	sddl := "S:"
	if add {
		sddl = "S:(ML;OICI;NW;;;LW)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, labelSecurityInformation, nil, nil, nil, sacl)
}
