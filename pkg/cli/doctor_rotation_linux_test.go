package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jev-guard/pkg/boundary"
)

func TestDoctorLongRotationSiblingIsUnverified(t *testing.T) {
	dir := t.TempDir()
	n := boundary.MaxResolvePathLength() - 3
	for n-len(dir) > 250 {
		dir = filepath.Join(dir, strings.Repeat("d", 200))
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(dir, strings.Repeat("a", n-len(dir)-1))
	if err := os.WriteFile(cfg.AuditLogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	r := &Runner{Stdout: &out}
	code := r.runDoctor(cfg, t.TempDir(), t.TempDir(), true)
	if code != 0 || !strings.Contains(out.String(), "rotation availability unverified") || strings.Contains(out.String(), "rotation unavailable") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}
