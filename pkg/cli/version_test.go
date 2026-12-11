package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVersionMatchesNPMPackage(t *testing.T) {
	t.Parallel()
	pkgPath := filepath.Join("..", "..", "npm", "jev-guard", "package.json")
	data, err := os.ReadFile(pkgPath)
	if err != nil {
		t.Fatalf("read %s: %v", pkgPath, err)
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		t.Fatalf("parse %s: %v", pkgPath, err)
	}
	if pkg.Version != Version {
		t.Fatalf("pkg/cli.Version = %q, but npm/jev-guard/package.json version = %q; keep them in sync", Version, pkg.Version)
	}
}
