package evaluator

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func TestClient_Evaluate_OverlapsTrustRootsAndTCPDial(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"answers":{"is_workspace_contained":{"type":"noul","noul":1},"destructive_potential":{"type":"score","score":0,"confidence":1},"violation_category":{"type":"choice","choice":"none","confidence":1}}}`))
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	rootsStarted := make(chan struct{})
	permitRoots := make(chan struct{})
	finishRoots := sync.OnceFunc(func() { close(permitRoots) })
	defer finishRoots()
	originalLoader := trustedSystemRoots
	t.Cleanup(func() { trustedSystemRoots = originalLoader })
	trustedSystemRoots = sync.OnceValue(func() *x509.CertPool {
		close(rootsStarted)
		<-permitRoots
		return pool
	})

	dialed := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		client := NewClient("test-key", server.URL, "", 5*time.Second)
		transport := client.HTTPClient.Transport.(*http.Transport)
		defer transport.CloseIdleConnections()
		dial := transport.DialContext
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			close(dialed)
			return conn, err
		}
		_, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "Read"})
		done <- err
	}()

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for _, started := range []<-chan struct{}{rootsStarted, dialed} {
		select {
		case <-started:
		case <-timer.C:
			finishRoots()
			<-done
			t.Fatal("root loading and TCP dial did not both start before roots were released")
		}
	}
	finishRoots()
	if err := <-done; err != nil {
		t.Fatalf("evaluation failed using loaded trust roots: %v", err)
	}
}
