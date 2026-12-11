package evaluator

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

// Not parallel: testing.AllocsPerRun panics while parallel tests run (Go 1.25+).
func TestLoadSystemRoots_DuplicateCertificates(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := func(serial int64, blockType string) []byte {
		t.Helper()
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Test CA"}}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	}
	write := func(path string, contents []byte) {
		t.Helper()
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}

	bundle := filepath.Join(t.TempDir(), "bundle.pem")
	write(bundle, certPEM(1, "CERTIFICATE"))
	dir := t.TempDir()
	write(filepath.Join(dir, "extra.pem"), certPEM(2, "CERTIFICATE"))
	alias := filepath.Join(dir, "duplicate.pem")
	write(alias, certPEM(1, "IGNORED PEM"))
	files, dirs := []string{bundle}, []string{dir}
	want := loadSystemRoots(files, dirs)
	if got := len(want.Subjects()); got != 2 {
		t.Fatalf("expected both roots with the same subject, got %d", got)
	}
	baselineAllocs := testing.AllocsPerRun(5, func() { loadSystemRoots(files, dirs) })
	write(alias, certPEM(1, "CERTIFICATE"))
	if got := loadSystemRoots(files, dirs); !got.Equal(want) {
		t.Fatal("an extra copy of a root changed the trusted set")
	}
	// The same bytes must still be decoded as PEM. Re-parsing them as DER
	// would add allocations for the certificate fields and key.
	if extra := testing.AllocsPerRun(5, func() { loadSystemRoots(files, dirs) }) - baselineAllocs; extra > 4 {
		t.Fatalf("duplicate root added %.0f allocations after PEM decoding", extra)
	}
}
