package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const (
	key     = "wt15ak_77db32f1ae8bff905ba26bea5c6ea364db4b6972a77cd6acdb3a8517ae0982fe2do6eY"
	metrics = "wt15ms_471bb0ad0f0290f0bbf53ea78d5b2d912b444275df299475d5a4019b7032abab"
	logs    = "wt15ls_f4095b1db561c82621c0dd7ac3739623e331f12ee5d08d84400de1da6adb2d84"
)

type route func(*http.Request) (*http.Response, error)

type fake struct{ routes map[string]route }

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) {
	if h, ok := f.routes[r.URL.Path]; ok {
		return h(r)
	}
	return reply(r, 404, "application/json", `{"status":404,"code":"not_found"}`), nil
}

func reply(r *http.Request, code int, contentType, body string, header ...string) *http.Response {
	resp := &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
	for i := 0; i+1 < len(header); i += 2 {
		resp.Header.Set(header[i], header[i+1])
	}
	return resp
}

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

func drive(t *testing.T, args []string, getenv func(string) string, f fake) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, getenv, &out, &errb, option.WithHTTPClient(&http.Client{Transport: f}), option.WithAPIURL("https://rest.example.test/v1"), option.WithIngestURL("https://ingest.example.test"))
	return code, out.String(), errb.String()
}

var healthy = fake{routes: map[string]route{
	"/v1/me": func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, "application/json", `{"data":{"key":{"name":"ci","scopes":["servers.view","domains.view"],"expires_at":null,"uuid":"k","last_four":"o6eY","created_at":1795161600000},"organisation":{"name":"Acme","uuid":"o"},"user":{}}}`,
			"Date", "Fri, 20 Nov 2026 10:00:00 GMT"), nil
	},
	"/api/metric-sources/ingest": func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, "application/json", `{"status":"success","data":{"metrics":[{"uuid":"1","key":"a","type":"count","status":"active"},{"uuid":"2","key":"b","type":"count","status":"active"},{"uuid":"3","key":"c","type":"level","status":"awaiting_approval"}],"limits":{"max_metrics":50,"used":3}}}`), nil
	},
}}

// T5: three valid credentials.
func TestT5ThreeCredentials(t *testing.T) {
	code, out, errs := drive(t, []string{"test"}, env("WT15_API_KEY", key, "WT15_METRICS_TOKEN", metrics, "WT15_LOGS_TOKEN", logs), healthy)
	if code != 0 || errs != "" {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, want := range []string{
		`[ok  ] API key: key "ci", scopes [servers.view, domains.view], organisation "Acme", expires never; clock skew`,
		"[ok  ] Metrics token: metrics: 2 active, 1 awaiting_approval; 3 of 50 used",
		"[note] Logs token: format valid; not checked remotely: log ingest has no read-only call, and a test push would store a line and mark the source as receiving",
		"All checks passed.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{key, metrics, logs} {
		if strings.Contains(out, secret) {
			t.Fatal("a credential in the output")
		}
	}
	// a refused key is a failed check, exit 1
	refused := fake{routes: map[string]route{"/v1/me": func(r *http.Request) (*http.Response, error) {
		return reply(r, 401, "application/json", `{"status":401,"code":"invalid_key","detail":"no","request_id":"rq-1"}`), nil
	}}}
	code, out, _ = drive(t, []string{"test"}, env("WT15_API_KEY", key), refused)
	if code != 1 || !strings.Contains(out, "[FAIL] API key: refused by WatchTower15 (401) invalid_key, request rq-1") || !strings.Contains(out, "A check failed.") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// T6: nothing set, and a malformed variable.
func TestT6Misconfigured(t *testing.T) {
	code, out, errs := drive(t, []string{"test"}, env(), healthy)
	if code != 2 || out != "" || !strings.Contains(errs, "WT15_API_KEY") || !strings.Contains(errs, "WT15_METRICS_TOKEN") || !strings.Contains(errs, "WT15_LOGS_TOKEN") || !strings.Contains(errs, "process environment") {
		t.Fatalf("exit %d: %q %q", code, out, errs)
	}
	for _, tc := range []struct{ name, value, kind string }{
		{"WT15_API_KEY", key[:70], "wt15ak_…"},
		{"WT15_METRICS_TOKEN", logs, "log source token"},
		{"WT15_LOGS_TOKEN", "garbage-value", "…"},
	} {
		code, out, errs = drive(t, []string{"test"}, env(tc.name, tc.value), healthy)
		if code != 2 || !strings.Contains(errs, tc.name+" is malformed") || !strings.Contains(errs, tc.kind) || strings.Contains(errs, tc.value) || out != "" {
			t.Errorf("%s: exit %d: %q %q", tc.name, code, out, errs)
		}
	}
	if code, _, errs := drive(t, []string{"test", "--nope"}, env(), healthy); code != 2 || !strings.Contains(errs, "Unknown option --nope") {
		t.Fatalf("%d %q", code, errs)
	}
	if code, _, errs := drive(t, []string{"frobnicate"}, env(), healthy); code != 2 || !strings.Contains(errs, "Usage") {
		t.Fatalf("%d %q", code, errs)
	}
	if code, _, _ := drive(t, []string{"help"}, env(), healthy); code != 0 {
		t.Fatalf("help exits %d", code)
	}
}

// T7: reachability with no credential.
func TestT7Reachability(t *testing.T) {
	jsonRefusal := func(r *http.Request) (*http.Response, error) {
		return reply(r, 401, "application/json", `{"status":401,"code":"unauthenticated","detail":"no key"}`), nil
	}
	both := fake{routes: map[string]route{"/v1/me": jsonRefusal, "/api/metric-sources/ingest": jsonRefusal}}
	code, out, _ := drive(t, []string{"test", "--reachability"}, env(), both)
	if code != 0 || !strings.Contains(out, "[ok  ] API: reached WatchTower15 (rest.example.test, HTTP 401)") || !strings.Contains(out, "[ok  ] Ingest: reached WatchTower15 (ingest.example.test, HTTP 401)") {
		t.Fatalf("exit %d: %s", code, out)
	}
	proxy := fake{routes: map[string]route{"/v1/me": jsonRefusal, "/api/metric-sources/ingest": func(r *http.Request) (*http.Response, error) {
		return reply(r, 502, "text/html; charset=utf-8", "<html>bad gateway</html>", "CF-Ray", "abc-LHR"), nil
	}}}
	code, out, _ = drive(t, []string{"test", "--reachability"}, env(), proxy)
	if code != 1 || !strings.Contains(out, "[FAIL] Ingest: an edge or proxy answered (ingest.example.test, HTTP 502, text/html; charset=utf-8, CF-Ray abc-LHR)") || !strings.Contains(out, "A check failed.") {
		t.Fatalf("exit %d: %s", code, out)
	}
	down := fake{routes: map[string]route{
		"/v1/me":                     func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") },
		"/api/metric-sources/ingest": func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") },
	}}
	code, out, _ = drive(t, []string{"test", "--reachability"}, env(), down)
	if code != 1 || strings.Count(out, "not reached") != 2 {
		t.Fatalf("exit %d: %s", code, out)
	}
	// a URL variable that is not a URL
	var o, e bytes.Buffer
	if code := run([]string{"test", "--reachability"}, env("WT15_API_URL", "http://example.com"), &o, &e); code != 2 || !strings.Contains(e.String(), "A URL variable is malformed") {
		t.Fatalf("%d %q", code, e.String())
	}
}

// T8: --json and version.
func TestT8JSONAndVersion(t *testing.T) {
	code, out, _ := drive(t, []string{"test", "--json"}, env("WT15_API_KEY", key, "WT15_LOGS_TOKEN", logs), healthy)
	var got struct {
		OK     bool `json:"ok"`
		Checks []struct{ Name, Label, Status, Text string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || !got.OK || len(got.Checks) != 2 {
		t.Fatalf("exit %d: %s (%v)", code, out, err)
	}
	if got.Checks[0].Name != "api_key" || got.Checks[0].Status != "ok" || !strings.Contains(got.Checks[0].Text, `organisation "Acme"`) || got.Checks[1].Name != "logs_token" || got.Checks[1].Status != "not_checked_remotely" {
		t.Fatalf("%+v", got.Checks)
	}
	code, out, _ = drive(t, []string{"version"}, env(), healthy)
	if code != 0 || !strings.HasPrefix(out, "watchtower15-go/"+watchtower15.Version+" go/") {
		t.Fatalf("%d %q", code, out)
	}
}
