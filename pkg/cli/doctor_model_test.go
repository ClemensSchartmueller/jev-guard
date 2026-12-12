package cli

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"

	"jev-guard/pkg/config"
	"strings"
	"testing"
)

func TestDoctorModelAnnotation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		model string
		want  string
	}{
		{"", "[OK]   Model: jev-latest (floating alias)"},
		{"jev-latest", "[OK]   Model: jev-latest (floating alias)"},
		{"jev-preview", "[OK]   Model: jev-preview (floating alias)"},
		{"jev-1.14.0", "[OK]   Model: jev-1.14.0 (pinned version)"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			cfg := doctorConfig(t)
			cfg.Model = tc.model
			out, code := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), true)
			if !strings.Contains(out, tc.want) {
				t.Fatalf("want %q in:\n%s", tc.want, out)
			}
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
		})
	}
}

// modelsServer serves the evaluation endpoint and handler at /v1/models.
func modelsServer(t *testing.T, models http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/systemone", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/v1/models", models)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func modelsConfig(t *testing.T, baseURL, model string) *config.Config {
	t.Helper()
	cfg := doctorConfig(t)
	cfg.BaseURL = baseURL
	cfg.APIKey = "sk-modelprobe"
	cfg.Model = model
	return cfg
}

func modelLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, " Model: ") {
			return line
		}
	}
	return ""
}

func TestDoctorModelListedIsOK(t *testing.T) {
	t.Parallel()
	var auth, method string
	srv := modelsServer(t, func(w http.ResponseWriter, req *http.Request) {
		auth, method = req.Header.Get("Authorization"), req.Method
		w.Write([]byte(`{"models":[{"name":"jev-latest"},{"name":"jev-1.14.0"}]}`))
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-1.14.0"), t.TempDir(), t.TempDir(), false)
	line := modelLine(out)
	if !strings.HasPrefix(line, "[OK]   Model: jev-1.14.0 (pinned version); available at "+srv.URL+"/v1/models") {
		t.Fatalf("unexpected model line %q in:\n%s", line, out)
	}
	if method != http.MethodGet || auth != "Bearer sk-modelprobe" {
		t.Fatalf("probe sent %s with Authorization %q", method, auth)
	}
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestDoctorModelUnlistedAliasFailsAndListsAvailable(t *testing.T) {
	t.Parallel()
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"models":[{"name":"jev-latest"},{"name":"jev-1.15.0"},{"name":"line\nbreak"}]}`))
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-preview"), t.TempDir(), t.TempDir(), false)
	want := "[FAIL] Model: jev-preview (floating alias); not offered by " + srv.URL + "/v1/models; available: jev-latest, jev-1.15.0 (and 1 more not shown)"
	if line := modelLine(out); line != want {
		t.Fatalf("model line\n got %q\nwant %q", line, want)
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

// The provider's listing currently names aliases only and accepts versioned
// IDs whether or not they are listed, so an unlisted pinned version is unverified.
func TestDoctorModelUnlistedPinnedVersionWarns(t *testing.T) {
	t.Parallel()
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"models":[{"name":"jev-latest"},{"name":"jev-preview"}]}`))
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-1.14.0"), t.TempDir(), t.TempDir(), false)
	want := "[WARN] Model: jev-1.14.0 (pinned version); not listed by " + srv.URL + "/v1/models; could not verify"
	if line := modelLine(out); !strings.HasPrefix(line, want) {
		t.Fatalf("model line\n got %q\nwant prefix %q", line, want)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
}

func TestDoctorModelEmptyListing(t *testing.T) {
	t.Parallel()
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"models":[]}`)) })
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
	want := "[FAIL] Model: jev-latest (floating alias); not offered by " + srv.URL + "/v1/models; available: none"
	if line := modelLine(out); line != want || code != 1 {
		t.Fatalf("exit %d, model line\n got %q\nwant %q", code, line, want)
	}
}

func TestDoctorModelProbeStatusErrors(t *testing.T) {
	t.Parallel()
	const marker = "upstream-detail-text"
	cases := []struct {
		name   string
		status int
		level  string
		code   int
	}{
		{"unauthorized", http.StatusUnauthorized, doctorFail, 1},
		{"forbidden", http.StatusForbidden, doctorFail, 1},
		{"server error", http.StatusInternalServerError, doctorWarn, 0},
		{"not found", http.StatusNotFound, doctorWarn, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				w.Write([]byte(marker + " sk-modelprobe"))
			})
			out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
			line := modelLine(out)
			if !strings.HasPrefix(line, tc.level+" Model: jev-latest") || !strings.Contains(line, "(HTTP "+strconv.Itoa(tc.status)+")") {
				t.Fatalf("model line %q", line)
			}
			if strings.Contains(out, marker) || strings.Contains(out, "modelprobe") {
				t.Fatalf("response body or API key echoed:\n%s", out)
			}
			if code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
		})
	}
}

func TestDoctorModelProbeUnreadableResponseWarns(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not json":        "upstream-detail-text",
		"wrong type":      `{"models":"upstream-detail-text"}`,
		"no models array": `{"status":"upstream-detail-text"}`,
		"null models":     `{"models":null}`,
		"numeric name":    `{"models":[{"name":7}]}`,
		"null name":       `{"models":[{"name":null}]}`,
		"missing name":    `{"models":[{"description":"upstream-detail-text"}]}`,
		"non-object":      `{"models":["upstream-detail-text"]}`,
		"top-level array": `[{"name":"jev-latest"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) })
			out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
			if line := modelLine(out); !strings.HasPrefix(line, "[WARN] Model: jev-latest (floating alias); could not check availability") {
				t.Fatalf("model line %q", line)
			}
			if strings.Contains(out, "upstream-detail-text") || code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
		})
	}
}

// roundTripFunc lets a test stand in for the network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func okResponse(req *http.Request, body io.Reader) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body), Request: req}
}

func TestDoctorModelProbeNetworkErrorWarns(t *testing.T) {
	t.Parallel()
	const base = "https://api.example.test/v1/systemone"
	runner := &Runner{HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1/models" {
			return nil, errors.New("dial failed: upstream-detail-text sk-modelprobe")
		}
		return okResponse(req, strings.NewReader("")), nil
	})}}
	out, code := doctorRun(t, runner, modelsConfig(t, base, "jev-latest"), t.TempDir(), t.TempDir(), false)
	want := "[WARN] Model: jev-latest (floating alias); could not check availability at https://api.example.test/v1/models: request failed"
	if line := modelLine(out); line != want {
		t.Fatalf("model line\n got %q\nwant %q", line, want)
	}
	if strings.Contains(out, "upstream-detail-text") || strings.Contains(out, "modelprobe") {
		t.Fatalf("transport error text echoed:\n%s", out)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
}

func TestDoctorModelProbeMalformedRedirectReportsStatus(t *testing.T) {
	t.Parallel()
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://[sk-modelprobe")
		w.WriteHeader(http.StatusFound)
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
	if line := modelLine(out); line != "[WARN] Model: jev-latest (floating alias); could not check availability at "+srv.URL+"/v1/models (HTTP 302)" {
		t.Fatalf("model line %q", line)
	}
	if strings.Contains(out, "modelprobe") || code != 0 {
		t.Fatalf("exit %d, redirect target echoed:\n%s", code, out)
	}
}

func TestDoctorModelProbeHidesNamesContainingAPIKey(t *testing.T) {
	t.Parallel()
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"models":[{"name":"jev-latest"},{"name":"echo-sk-modelprobe"}]}`))
	})
	out, _ := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-preview"), t.TempDir(), t.TempDir(), false)
	if line := modelLine(out); !strings.HasSuffix(line, "available: jev-latest (and 1 more not shown)") {
		t.Fatalf("model line %q", line)
	}
	if strings.Contains(out, "modelprobe") {
		t.Fatalf("API key echoed:\n%s", out)
	}
}

// countingBody is an endless JSON-looking body that records how much was read.
type countingBody struct{ read int }

func (b *countingBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	b.read += len(p)
	return len(p), nil
}

func (b *countingBody) Close() error { return nil }

func TestDoctorModelProbeResponseCap(t *testing.T) {
	t.Parallel()
	const base = "https://api.example.test/v1/systemone"
	body := &countingBody{}
	runner := &Runner{HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v1/models" {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, Request: req}, nil
		}
		return okResponse(req, strings.NewReader("")), nil
	})}}
	out, code := doctorRun(t, runner, modelsConfig(t, base, "jev-latest"), t.TempDir(), t.TempDir(), false)
	if line := modelLine(out); line != "[WARN] Model: jev-latest (floating alias); could not check availability at https://api.example.test/v1/models: response larger than 1 MiB" {
		t.Fatalf("model line %q", line)
	}
	if body.read > 1<<20+1 {
		t.Fatalf("read %d bytes, want at most 1 MiB + 1", body.read)
	}
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestDoctorModelProbeDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	var followed bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		w.Write([]byte(`{"models":[{"name":"jev-latest"}]}`))
	}))
	defer other.Close()
	srv := modelsServer(t, func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, other.URL+"/v1/models", http.StatusFound)
	})
	out, _ := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
	if followed {
		t.Fatal("probe followed a redirect")
	}
	if line := modelLine(out); !strings.HasPrefix(line, "[WARN] Model: jev-latest (floating alias); could not check availability") || !strings.Contains(line, "(HTTP 302)") {
		t.Fatalf("model line %q", line)
	}
}

func TestDoctorModelProbeGating(t *testing.T) {
	t.Parallel()
	var probed bool
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		probed = true
		w.Write([]byte(`{"models":[]}`))
	})
	host := strings.TrimPrefix(srv.URL, "http://")
	cases := []struct {
		name    string
		baseURL string
		apiKey  string
		offline bool
		reason  string
	}{
		{"offline", srv.URL + "/v1/systemone", "sk-modelprobe", true, "--offline"},
		{"no api key", srv.URL + "/v1/systemone", "", false, "no API key"},
		{"other path", srv.URL + "/v1/evaluate", "sk-modelprobe", false, "base_url is not a validated /v1/systemone endpoint"},
		{"query", srv.URL + "/v1/systemone?x=1", "sk-modelprobe", false, "base_url is not a validated /v1/systemone endpoint"},
		{"fragment", srv.URL + "/v1/systemone#x", "sk-modelprobe", false, "base_url is not a validated /v1/systemone endpoint"},
		{"credentials", "http://user:pass@" + host + "/v1/systemone", "sk-modelprobe", false, "base_url is not a validated /v1/systemone endpoint"},
		{"plain http", "http://" + strings.Replace(host, "127.0.0.1", "example.invalid", 1) + "/v1/systemone", "sk-modelprobe", false, "base_url is not a validated /v1/systemone endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probed = false
			cfg := modelsConfig(t, tc.baseURL, "jev-1.14.0")
			cfg.APIKey = tc.apiKey
			out, _ := doctorRun(t, &Runner{}, cfg, t.TempDir(), t.TempDir(), tc.offline)
			if probed {
				t.Fatal("models endpoint was probed")
			}
			if line, want := modelLine(out), "[OK]   Model: jev-1.14.0 (pinned version); availability not checked ("+tc.reason+")"; line != want {
				t.Fatalf("model line\n got %q\nwant %q", line, want)
			}
		})
	}
}

func TestDoctorModelProbeKeepsEscapedPathPrefix(t *testing.T) {
	t.Parallel()
	var probed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "" {
			probed = append(probed, req.URL.EscapedPath())
			w.Write([]byte(`{"models":[{"name":"jev-latest"}]}`))
		}
	}))
	t.Cleanup(srv.Close)
	out, _ := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/tenant%2Fa/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
	if len(probed) != 1 || probed[0] != "/tenant%2Fa/v1/models" {
		t.Fatalf("probed %q, want [/tenant%%2Fa/v1/models]", probed)
	}
	if line := modelLine(out); line != "[OK]   Model: jev-latest (floating alias); available at "+srv.URL+"/tenant%2Fa/v1/models" {
		t.Fatalf("model line %q", line)
	}
}

// A user base_url that fails validation is dropped by the loader while its API
// key is kept; doctor must not then send that key to the default endpoint.
func TestDoctorModelProbeSkippedWhenUserBaseURLRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	userPath := filepath.Join(dir, ".jevguard.json")
	if err := os.WriteFile(userPath, []byte(`{"api_key":"sk-modelprobe","base_url":"http://example.invalid/v1/systemone"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.LoadConfigWithPaths(nil, userPath, filepath.Join(dir, "trust.json"))
	if cfg.APIKey != "sk-modelprobe" {
		t.Fatalf("setup: API key not loaded: %q", cfg.APIKey)
	}
	var authenticated []string
	runner := &Runner{HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "" || req.URL.Path == "/v1/models" {
			authenticated = append(authenticated, req.URL.String())
		}
		return okResponse(req, strings.NewReader("")), nil
	})}}
	out, _ := doctorRun(t, runner, cfg, t.TempDir(), t.TempDir(), false)
	if len(authenticated) != 0 {
		t.Fatalf("API key sent despite rejected base_url: %q", authenticated)
	}
	if line, want := modelLine(out), "[OK]   Model: jev-latest (floating alias); availability not checked (user config base_url was rejected)"; line != want {
		t.Fatalf("model line\n got %q\nwant %q", line, want)
	}
}
