package judgmentcache

import (
	"os"
	"testing"

	"jev-guard/internal/testprofile"
)

func TestMain(m *testing.M) {
	os.Exit(testprofile.Run(m, nil))
}
