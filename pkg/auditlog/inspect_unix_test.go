//go:build unix

package auditlog

import "testing"

func TestCanRestrict(t *testing.T) {
	if canRestrict(0660, 1000, 1001) {
		t.Error("group write access cannot authorize chmod")
	}
	if !canRestrict(0660, 1000, 1000) || !canRestrict(0660, 1000, 0) {
		t.Error("owner and root can restrict loose permissions")
	}
	if !canRestrict(0600, 1000, 1001) {
		t.Error("a private file needs no chmod")
	}
}
