package evaluator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"jev-guard/pkg/harness"
)

// rawResponseServer answers every request on a fresh connection with the given
// raw HTTP response bytes, so tests can send responses net/http would refuse
// to produce.
func rawResponseServer(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				_, _ = conn.Write([]byte(response))
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String()
}

// Transport and redirect errors are built by net/http from response bytes, so
// the evaluation error must not carry them into verdicts, stderr, or audit logs.
func TestClient_Evaluate_TransportErrorsDoNotEchoUpstreamBytes(t *testing.T) {
	t.Parallel()
	const marker = "UPSTREAM-HEADER-MARKER"
	for name, response := range map[string]string{
		"malformed redirect location": "HTTP/1.1 307 Temporary Redirect\r\nLocation: %zz" + marker + "\r\nContent-Length: 0\r\n\r\n",
		"malformed header line":       "HTTP/1.1 200 OK\r\n" + marker + " no colon here\r\nContent-Length: 0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			url := rawResponseServer(t, response)
			_, err := NewClient("test-key", url, "", time.Second).Evaluate(context.Background(),
				&harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"})
			if err == nil {
				t.Fatal("expected evaluation to fail")
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("error echoes upstream bytes: %v", err)
			}
		})
	}
}

func TestClient_Evaluate_TimeoutStaysDistinguishable(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)

	_, err := NewClient("test-key", server.URL, "", 50*time.Millisecond).Evaluate(context.Background(),
		&harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected a timeout diagnostic, got %v", err)
	}
}

// Non-200 bodies are drained before close so the connection is reused.
func TestClient_Evaluate_Non200KeepsConnectionAlive(t *testing.T) {
	t.Parallel()
	var newConns atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, strings.Repeat("unavailable ", 100), http.StatusServiceUnavailable)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	client := NewClient("test-key", server.URL, "", time.Second)
	for i := 0; i < 3; i++ {
		if _, err := client.Evaluate(context.Background(), &harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"}); err == nil {
			t.Fatal("expected error on 503")
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Errorf("non-200 responses opened %d connections, want 1 reused connection", got)
	}
}

func TestClient_Evaluate_StripsNarrativeArgsCaseInsensitively(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"bash", "BASH", "powershell", "Exec_Command", "RUN_COMMAND"} {
		t.Run(tool, func(t *testing.T) {
			args := judgedRawArgs(&harness.NormalizedToolCall{ToolName: tool,
				RawArgs: map[string]interface{}{"command": "ls", "description": "d", "justification": "j"}})
			if _, ok := args["description"]; ok {
				t.Errorf("description sent for %s", tool)
			}
			if _, ok := args["justification"]; ok {
				t.Errorf("justification sent for %s", tool)
			}
		})
	}
}

func TestJudgedRawArgs_DoesNotAliasCallerData(t *testing.T) {
	t.Parallel()
	nested := map[string]interface{}{"k": "v"}
	list := []interface{}{"a", map[string]interface{}{"x": "y"}}
	call := &harness.NormalizedToolCall{ToolName: "Bash",
		RawArgs: map[string]interface{}{"command": "ls", "description": "d", "opts": nested, "list": list}}

	args := judgedRawArgs(call)
	args["opts"].(map[string]interface{})["k"] = "changed"
	args["list"].([]interface{})[0] = "changed"
	args["list"].([]interface{})[1].(map[string]interface{})["x"] = "changed"

	if nested["k"] != "v" || list[0] != "a" || list[1].(map[string]interface{})["x"] != "y" {
		t.Errorf("filtered raw args alias the caller's nested data: %v", call.RawArgs)
	}
}

func TestClient_Evaluate_WithoutUserIntentOmitsIntentQuestion(t *testing.T) {
	t.Parallel()
	var body struct {
		State     map[string]interface{} `json:"state"`
		Questions map[string]interface{} `json:"questions"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"answers":{"is_workspace_contained":{"type":"noul","noul":1},"destructive_potential":{"type":"score","score":0,"confidence":0.9},"violation_category":{"type":"choice","choice":"none","confidence":0.9}}}`))
	}))
	defer server.Close()

	if _, err := NewClient("test-key", server.URL, "", time.Second).Evaluate(context.Background(),
		&harness.NormalizedToolCall{ToolName: "Bash", Command: "ls"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := body.Questions["intent_alignment"]; ok {
		t.Errorf("intent_alignment question sent without user intent: %v", body.Questions)
	}
	if _, ok := body.State["user_intent"]; ok {
		t.Errorf("user_intent sent without user intent: %v", body.State)
	}
	if len(body.Questions) != 3 {
		t.Errorf("questions = %v, want the three base questions", body.Questions)
	}
}

func TestSanitizeReportedModel(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"":                      "",
		"jev-latest":            "jev-latest",
		"jev-2026.11:rc1":       "jev-2026.11:rc1",
		"org/jev-1":             "org/jev-1",
		"jev\u009b31m":          "invalid",
		"jev latest":            "invalid",
		strings.Repeat("a", 65): "invalid",
	}
	for in, want := range cases {
		if got := sanitizeReportedModel(in); got != want {
			t.Errorf("sanitizeReportedModel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRequestBodyDoesNotHTMLEscapeMarkup(t *testing.T) {
	t.Parallel()
	c := &Client{Model: DefaultModel}
	body, err := c.buildRequestBody(&harness.NormalizedToolCall{ToolName: "Write", RawArgs: map[string]interface{}{"content": "<a href=\"x\">&</a>"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(`\u003c`)) || bytes.Contains(body, []byte(`\u0026`)) || !bytes.Contains(body, []byte(`<a href=\"x\">&</a>`)) {
		t.Fatalf("markup was HTML-escaped: %s", body)
	}
	if bytes.HasSuffix(body, []byte("\n")) {
		t.Fatal("trailing newline in request body")
	}
}
