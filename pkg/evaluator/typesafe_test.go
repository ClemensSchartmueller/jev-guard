package evaluator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

func TestClient_Evaluate_Success(t *testing.T) {
	t.Parallel()
	mockResponse := `{
		"model": "jev-latest",
		"answers": {
			"is_workspace_contained": {
				"type": "noul",
				"noul": 0.98
			},
			"destructive_potential": {
				"type": "score",
				"score": 0.45,
				"confidence": 0.91
			},
			"violation_category": {
				"type": "choice",
				"choice": "none",
				"confidence": 0.96
			}
		},
		"usage": {
			"input_tokens": 120,
			"output_tokens": 30
		}
	}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}

		var reqBody map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}

		if reqBody["model"] != "jev-latest" {
			http.Error(w, "wrong model", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(mockResponse))
	}))
	defer server.Close()

	client := NewClient("test-key", server.URL, "jev-latest", 1*time.Second)

	call := &harness.NormalizedToolCall{
		ToolName:   "write_to_file",
		TargetPath: "pkg/foo/bar.go",
		Cwd:        "/app",
	}

	judgments, err := client.Evaluate(context.Background(), call)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if judgments.IsWorkspaceContained != 0.98 {
		t.Errorf("expected IsWorkspaceContained 0.98, got %f", judgments.IsWorkspaceContained)
	}
	if judgments.DestructivePotential != 0.45 {
		t.Errorf("expected DestructivePotential 0.45, got %f", judgments.DestructivePotential)
	}
	if judgments.ViolationCategory != "none" {
		t.Errorf("expected ViolationCategory 'none', got %s", judgments.ViolationCategory)
	}
}

func TestClient_Evaluate_CustomModel(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if reqBody["model"] != "custom-jev-v2" {
			http.Error(w, "unexpected model", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{
			"model": "custom-jev-v2",
			"answers": {
				"is_workspace_contained": {"type": "noul", "noul": 1.0},
				"destructive_potential": {"type": "score", "score": 0.1, "confidence": 0.9},
				"violation_category": {"type": "choice", "choice": "none", "confidence": 0.9}
			}
		}`))
	}))
	defer server.Close()

	client := NewClient("test-key", server.URL, "custom-jev-v2", 1*time.Second)
	judgments, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "view_file"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if judgments.IsWorkspaceContained != 1.0 {
		t.Errorf("expected IsWorkspaceContained 1.0, got %f", judgments.IsWorkspaceContained)
	}
}

func TestClient_Evaluate_MissingKey(t *testing.T) {
	t.Parallel()
	client := NewClient("", "", "", 1*time.Second)
	_, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{})
	if err != ErrMissingAPIKey {
		t.Errorf("expected ErrMissingAPIKey, got %v", err)
	}
}

func TestClient_Evaluate_ServerError(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewClient("test-key", server.URL, "", 1*time.Second)
	_, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{})
	if err == nil {
		t.Errorf("expected error on 500 status, got nil")
	}
}

func TestClient_Evaluate_WithUserIntent(t *testing.T) {
	t.Parallel()
	mockResponse := `{
		"model": "jev-latest",
		"answers": {
			"is_workspace_contained": { "type": "noul", "noul": 0.99 },
			"destructive_potential": { "type": "score", "score": 1.5, "confidence": 0.95 },
			"violation_category": { "type": "choice", "choice": "none", "confidence": 0.99 },
			"intent_alignment": { "type": "choice", "choice": "explicitly_requested", "confidence": 0.98 }
		}
	}`

	var receivedUserIntent string
	var hasIntentQuestion bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)

		if state, ok := reqBody["state"].(map[string]interface{}); ok {
			if intent, ok := state["user_intent"].(string); ok {
				receivedUserIntent = intent
			}
		}

		if questions, ok := reqBody["questions"].(map[string]interface{}); ok {
			if _, ok := questions["intent_alignment"]; ok {
				hasIntentQuestion = true
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(mockResponse))
	}))
	defer server.Close()

	client := NewClient("test-key", server.URL, "jev-latest", 1*time.Second)

	call := &harness.NormalizedToolCall{
		ToolName:   "run_command",
		Command:    "rm -rf dist",
		UserIntent: "Please clean up the dist folder",
	}

	judgments, err := client.Evaluate(context.Background(), call)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if receivedUserIntent != "Please clean up the dist folder" {
		t.Errorf("expected user_intent to be sent in state, got %q", receivedUserIntent)
	}
	if !hasIntentQuestion {
		t.Errorf("expected intent_alignment question to be sent when user_intent is present")
	}
	if judgments.IntentAlignment != "explicitly_requested" {
		t.Errorf("expected IntentAlignment 'explicitly_requested', got %q", judgments.IntentAlignment)
	}
	if judgments.IntentConfidence != 0.98 {
		t.Errorf("expected IntentConfidence 0.98, got %f", judgments.IntentConfidence)
	}
}

func TestClient_Evaluate_RecordsAnsweringModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, modelField, want string
	}{
		{"versioned model reported for floating alias", `"model": "jev-1.14.0",`, "jev-1.14.0"},
		{"model omitted", ``, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{` + tc.modelField + `
					"answers": {
						"is_workspace_contained": {"type": "noul", "noul": 1.0},
						"destructive_potential": {"type": "score", "score": 0.1, "confidence": 0.9},
						"violation_category": {"type": "choice", "choice": "none", "confidence": 0.9}
					}
				}`))
			}))
			defer server.Close()

			client := NewClient("test-key", server.URL, DefaultModel, 1*time.Second)
			judgments, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "view_file"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if judgments.Model != tc.want {
				t.Errorf("Model = %q, want %q", judgments.Model, tc.want)
			}
		})
	}
}

func TestClient_TransportIgnoresEnvironment(t *testing.T) {
	if os.Getenv("JEV_TRANSPORT_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestClient_TransportIgnoresEnvironment$")
		cmd.Env = append(os.Environ(), "JEV_TRANSPORT_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	// A fresh process prevents cached proxy settings or roots hiding regressions.

	// Use a non-loopback URL so ProxyFromEnvironment's loopback exemption cannot
	// hide a regression. Only the test's dialer maps the endpoint to loopback.
	var proxyConnections atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyConnections.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("API key leaked to proxy")
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	proxy.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			proxyConnections.Add(1)
		}
	}
	var endpointRequests atomic.Int32
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		endpointRequests.Add(1)
		w.Write([]byte(`{"answers":{}}`))
	}))
	defer endpoint.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpoint.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("SSL_CERT_DIR", filepath.Dir(caFile))
	client := NewClient("secret-test-key", "https://example.com", "", time.Second)
	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatal("expected explicit *http.Transport")
	}
	defer transport.CloseIdleConnections()
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS minimum must be 1.2")
	}
	transport.TLSClientConfig.ServerName = "127.0.0.1"
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "example.com:443" {
			addr = endpoint.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	// The environment-selected certificate must not authorize even a direct
	// connection. It is a trust anchor accepted by a control verifier below.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	if _, err := endpoint.Certificate().Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "bash", Command: "ls"}); err == nil {
		t.Fatal("environment-selected CA was trusted")
	}
	if proxyConnections.Load() != 0 {
		t.Fatal("connected to environment-selected proxy")
	}
	if endpointRequests.Load() != 0 {
		t.Fatal("sent API key to untrusted TLS endpoint")
	}
}

func TestClient_HTTP2DebugDoesNotLeakKey(t *testing.T) {
	t.Parallel()
	const key = "secret-http2-regression-key"
	if os.Getenv("JEV_HTTP2_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestClient_HTTP2DebugDoesNotLeakKey$")
		cmd.Env = append(os.Environ(), "JEV_HTTP2_CHILD=1", "GODEBUG=http2debug=2")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), key) {
			t.Fatal("API key appeared in child stdout/stderr")
		}
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return
	}
	proto := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto <- r.Proto
		w.Write([]byte(`{"answers":{"is_workspace_contained":{"type":"noul","noul":0.95},"destructive_potential":{"type":"score","score":0,"confidence":0.95},"violation_category":{"type":"choice","choice":"none","confidence":0.95}}}`))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := NewClient(key, server.URL, "", time.Second)
	transport := client.HTTPClient.Transport.(*http.Transport)
	defer transport.CloseIdleConnections()
	// Inject trust only into this client's TLS configuration.
	transport.TLSClientConfig.RootCAs = x509.NewCertPool()
	transport.TLSClientConfig.RootCAs.AddCert(server.Certificate())
	if _, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "bash", Command: "ls"}); err != nil {
		t.Fatal(err)
	}
	if got := <-proto; got != "HTTP/1.1" {
		t.Fatalf("request protocol = %s, want HTTP/1.1", got)
	}
}

// Free-text description and justification arguments on built-in execution tools
// are the agent's own narrative, not part of what runs, so they are withheld
// from the judge. MCP tool arguments are sent as given.
func TestClient_Evaluate_StripsNarrativeArgsFromBuiltInExecutionTools(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		tool  string
		strip bool
	}{
		{"Bash", true},
		{"PowerShell", true},
		{"exec_command", true},
		{"run_command", true},
		{"mcp__github__create_issue", false},
		{"Write", false},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			var rawArgs map[string]interface{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					State struct {
						RawArgs map[string]interface{} `json:"raw_args"`
					} `json:"state"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				rawArgs = body.State.RawArgs
				w.Write([]byte(`{"answers":{"is_workspace_contained":{"type":"noul","noul":1},"destructive_potential":{"type":"score","score":0,"confidence":0.9},"violation_category":{"type":"choice","choice":"none","confidence":0.9}}}`))
			}))
			defer server.Close()

			args := map[string]interface{}{"command": "ls", "cwd": "/tool-directory", "description": "harmless listing", "justification": "user asked"}
			call := &harness.NormalizedToolCall{ToolName: tc.tool, Command: "ls", Cwd: "/harness-directory", RawArgs: args}
			if _, err := NewClient("test-key", server.URL, "", time.Second).Evaluate(context.Background(), call); err != nil {
				t.Fatal(err)
			}

			if _, sent := rawArgs["command"]; sent || rawArgs["cwd"] != "/tool-directory" {
				t.Errorf("raw_args = %v, want redundant command omitted and distinct cwd kept", rawArgs)
			}
			for _, key := range []string{"description", "justification"} {
				if _, sent := rawArgs[key]; sent == tc.strip {
					t.Errorf("raw_args[%q] sent = %t, want %t", key, sent, !tc.strip)
				}
			}
			if len(args) != 4 || len(call.RawArgs) != 4 {
				t.Errorf("caller's raw args were modified: %v", call.RawArgs)
			}
		})
	}
}
