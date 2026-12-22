//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Option A1: write-restricted token. Restricting SIDs count only for access Windows classes as writing.

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

const (
	disableMaxPrivilege = 0x1
	luaToken            = 0x4
	writeRestricted     = 0x8
	accessModify        = 0x1301BF | 0x40 // modify + delete child
)

// rootSid gives each approved root its own SID, so an entry left on one root grants nothing to a session on another.
func rootSid(root string) *windows.SID {
	abs, _ := filepath.Abs(root)
	h := sha256.Sum256([]byte(strings.ToLower(abs)))
	n := func(i int) uint32 { return binary.LittleEndian.Uint32(h[i*4:]) }
	s, err := windows.StringToSid(fmt.Sprintf("S-1-5-21-%d-%d-%d-%d", n(0), n(1), n(2), n(3)))
	check(err)
	return s
}

func logonSid(t windows.Token) (*windows.SID, error) {
	g, err := t.GetTokenGroups()
	if err != nil {
		return nil, err
	}
	for _, e := range g.AllGroups() {
		if e.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			return e.Sid.Copy()
		}
	}
	return nil, fmt.Errorf("no logon SID")
}

func restrictedToken(roots []string) (windows.Token, error) {
	base, err := ownToken()
	if err != nil {
		return 0, err
	}
	defer base.Close()
	logon, err := logonSid(base)
	if err != nil {
		return 0, err
	}
	everyone, _ := windows.CreateWellKnownSid(windows.WinWorldSid)
	sids := []windows.SIDAndAttributes{{Sid: logon}, {Sid: everyone}}
	for _, r := range roots {
		sids = append(sids, windows.SIDAndAttributes{Sid: rootSid(r)})
	}
	var t windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(base), disableMaxPrivilege|luaToken|writeRestricted, 0, 0, 0, 0,
		uintptr(len(sids)), uintptr(unsafe.Pointer(&sids[0])), uintptr(unsafe.Pointer(&t)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	return t, setDefaultDacl(t, base, logon)
}

// Pipes and other objects a contained process creates must be usable by its own children.
func setDefaultDacl(t, base windows.Token, logon *windows.SID) error {
	u, err := base.GetTokenUser()
	if err != nil {
		return err
	}
	sys, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	var ea []windows.EXPLICIT_ACCESS
	for _, s := range []*windows.SID{logon, u.User.Sid, sys} {
		ea = append(ea, grant(s, windows.GENERIC_ALL, 0))
	}
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return err
	}
	info := struct{ d *windows.ACL }{acl}
	return windows.SetTokenInformation(t, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
}

func grant(s *windows.SID, access windows.ACCESS_MASK, inherit uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{AccessPermissions: access, AccessMode: windows.GRANT_ACCESS, Inheritance: inherit,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(s)}}
}

// aclRoot adds or removes the entry on the approved root. Windows copies it to every file below.
func aclRoot(root string, add bool) error {
	sd, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	e := grant(rootSid(root), accessModify, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	if !add {
		e.AccessMode = windows.REVOKE_ACCESS
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{e}, old)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
