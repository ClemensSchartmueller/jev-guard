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
	t.Run("missing parent", func(t *testing.T) {
		cfg := doctorConfig(t)
		cfg.AuditLogPath = filepath.Join(dir, strings.Repeat("a", n-len(dir)-1))
		var out strings.Builder
		r := &Runner{Stdout: &out}
		if code := r.runDoctor(cfg, t.TempDir(), t.TempDir(), true); code != 0 || !strings.Contains(out.String(), "rotation availability unverified") {
			t.Fatalf("exit %d: %s", code, out.String())
		}
	})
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

func TestDoctorLongPathWithOversizedRotationComponent(t *testing.T) {
	dir := t.TempDir()
	parentLength := boundary.MaxResolvePathLength() - 3 - 1 - 255
	for len(dir) < parentLength {
		size := min(200, parentLength-len(dir)-1)
		if size == 0 {
			t.Fatal("invalid fixture directory length")
		}
		if parentLength-len(dir)-size == 2 {
			size--
		}
		dir = filepath.Join(dir, strings.Repeat("d", size))
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := doctorConfig(t)
	cfg.AuditLogPath = filepath.Join(dir, strings.Repeat("a", 255))
	if err := os.WriteFile(cfg.AuditLogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	r := &Runner{Stdout: &out}
	code := r.runDoctor(cfg, t.TempDir(), t.TempDir(), true)
	if code != 1 || !strings.Contains(out.String(), "[FAIL] Audit log: rotated file") || !strings.Contains(out.String(), "rotation unavailable") || strings.Contains(out.String(), "rotation availability unverified") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}
