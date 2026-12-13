package evaluator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func cacheKeyCall() *harness.NormalizedToolCall {
	return &harness.NormalizedToolCall{
		ToolName:   "Bash",
		Command:    "go test ./...",
		Cwd:        "/app",
		UserIntent: "run tests",
		RawArgs:    map[string]interface{}{"command": "go test ./..."},
	}
}

func TestCacheKey_DifferentAPIKeysGiveDifferentKeys(t *testing.T) {
	a, err := NewClient("key-a", "https://api.example.test/v1", "jev-latest", time.Second).CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewClient("key-b", "https://api.example.test/v1", "jev-latest", time.Second).CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("different API keys must give different cache keys, both %s", a)
	}
}

func TestCacheKey_SameAPIKeyIsStable(t *testing.T) {
	c := NewClient("key-a", "https://api.example.test/v1", "jev-latest", time.Second)
	first, err := c.CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewClient("key-a", "https://api.example.test/v1", "jev-latest", time.Second).CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same API key and input must give a stable cache key: %s vs %s", first, second)
	}
	if len(first) != 64 {
		t.Fatalf("cache key must be 64 lowercase hex characters, got %q", first)
	}
}

func TestCacheKey_EmptyAPIKeyIsRejected(t *testing.T) {
	key, err := NewClient("", "https://api.example.test/v1", "jev-latest", time.Second).CacheKey(cacheKeyCall(), false)
	if !errors.Is(err, ErrMissingAPIKey) || key != "" {
		t.Fatalf("empty API key must yield no cache key, got key=%q err=%v", key, err)
	}
}

func TestEvaluate_AuthStatusIsAuthFailureAndAPIFailure(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusTooManyRequests} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer server.Close()
			_, err := NewClient("key-a", server.URL, "jev-latest", time.Second).Evaluate(context.Background(), cacheKeyCall())
			if !errors.Is(err, ErrAPIFailure) {
				t.Fatalf("status %d must satisfy ErrAPIFailure, got %v", status, err)
			}
			wantAuth := status == http.StatusUnauthorized || status == http.StatusForbidden
			if got := errors.Is(err, ErrAuthFailure); got != wantAuth {
				t.Fatalf("status %d: errors.Is(err, ErrAuthFailure)=%t, want %t (err=%v)", status, got, wantAuth, err)
			}
		})
	}
}

// The cache key is HMAC-SHA-256 keyed with the API key over the schema
// version, base URL, and request body, each separated by a zero byte.
func TestCacheKey_KnownAnswer(t *testing.T) {
	const want = "e3755b35a731480cd1850b24de8472c3d909ca6e79b5c0cdb421e51d568cb078"
	got := cacheKeyFor("test-key", "https://api.example.test/v1", []byte(`{"model":"jev-latest"}`))
	if got != want {
		t.Fatalf("cache key construction changed: got %s, want %s", got, want)
	}
}

func TestCacheKey_UsesRequestBody(t *testing.T) {
	c := NewClient("key-a", "https://api.example.test/v1", "jev-latest", time.Second)
	payload, err := c.encodedRequestBody(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := cacheKeyFor("key-a", "https://api.example.test/v1", payload); got != want {
		t.Fatalf("CacheKey = %s, want %s", got, want)
	}
}

// Keys from the earlier unkeyed construction (plain SHA-256 under schema v1)
// must not match any key produced now.
func TestCacheKey_UnkeyedV1KeysDoNotMatch(t *testing.T) {
	c := NewClient("key-a", "https://api.example.test/v1", "jev-latest", time.Second)
	payload, err := c.encodedRequestBody(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.CacheKey(cacheKeyCall(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v1", CacheSchemaVersion} {
		h := sha256.New()
		h.Write([]byte(version))
		h.Write([]byte{0})
		h.Write([]byte("https://api.example.test/v1"))
		h.Write([]byte{0})
		h.Write(payload)
		if unkeyed := hex.EncodeToString(h.Sum(nil)); unkeyed == got {
			t.Fatalf("unkeyed %s key %s still matches", version, unkeyed)
		}
	}
	if CacheSchemaVersion == "v1" {
		t.Fatal("cache schema version must move past v1 so unkeyed entries stop matching")
	}
}
