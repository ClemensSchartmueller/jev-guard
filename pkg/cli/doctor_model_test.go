package cli

import (
	"net/http"
	"net/http/httptest"
	"strconv"

	"jev-guard/pkg/config"
	"strings"
	"testing"
)

func TestDoctorModelAnnotation(t *testing.T) {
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

func TestDoctorModelMissingFailsAndListsAvailable(t *testing.T) {
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"models":[{"name":"jev-latest"},{"name":"jev-1.15.0"},{"name":"line\nbreak"}]}`))
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-1.14.0"), t.TempDir(), t.TempDir(), false)
	want := "[FAIL] Model: jev-1.14.0 (pinned version); not offered by " + srv.URL + "/v1/models; available: jev-latest, jev-1.15.0 (and 1 more not shown)"
	if line := modelLine(out); line != want {
		t.Fatalf("model line\n got %q\nwant %q", line, want)
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

func TestDoctorModelProbeStatusErrors(t *testing.T) {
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
	for name, body := range map[string]string{
		"not json":   "upstream-detail-text",
		"wrong type": `{"models":"upstream-detail-text"}`,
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

func TestDoctorModelProbeNetworkErrorWarns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL + "/v1/systemone"
	srv.Close()
	out, _ := doctorRun(t, &Runner{}, modelsConfig(t, base, "jev-latest"), t.TempDir(), t.TempDir(), false)
	if line := modelLine(out); !strings.HasPrefix(line, "[WARN] Model: jev-latest (floating alias); could not check availability at "+strings.TrimSuffix(base, "systemone")+"models: ") {
		t.Fatalf("model line %q", line)
	}
}

func TestDoctorModelProbeResponseCap(t *testing.T) {
	srv := modelsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		padding := strings.Repeat("x", 1<<20)
		w.Write([]byte(`{"models":[{"name":"jev-latest"}],"padding":"` + padding + `"}`))
	})
	out, code := doctorRun(t, &Runner{}, modelsConfig(t, srv.URL+"/v1/systemone", "jev-latest"), t.TempDir(), t.TempDir(), false)
	if line := modelLine(out); line != "[WARN] Model: jev-latest (floating alias); could not check availability at "+srv.URL+"/v1/models: response larger than 1 MiB" {
		t.Fatalf("model line %q", line)
	}
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestDoctorModelProbeDoesNotFollowRedirects(t *testing.T) {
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
