package watchtower15

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const hexBody = "77db32f1ae8bff905ba26bea5c6ea364db4b6972a77cd6acdb3a8517ae0982fe"

func testKey() string { return credentials.APIKeyPrefix + hexBody + credentials.Checksum(hexBody) }

const (
	testMetricsToken = "wt15ms_471bb0ad0f0290f0bbf53ea78d5b2d912b444275df299475d5a4019b7032abab"
	testLogsToken    = "wt15ls_f4095b1db561c82621c0dd7ac3739623e331f12ee5d08d84400de1da6adb2d84"
)

func mustClient(t *testing.T, opts ...option.RequestOption) *Client {
	t.Helper()
	c, err := NewClient(opts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func asConfigError(t *testing.T, err error) *ConfigError {
	t.Helper()
	var ce *ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("want a *ConfigError, got %T: %v", err, err)
	}
	if !errors.Is(err, ErrConfiguration) {
		t.Fatalf("errors.Is(err, ErrConfiguration) is false for %v", err)
	}
	return ce
}

// C1: a client with no credential builds; a call that needs one is refused naming the option and the variable.
func TestC1NoCredentialBuildsAndEachCallIsRefused(t *testing.T) {
	c := mustClient(t)
	cases := []struct{ kind, option, variable, shortName string }{
		{credentials.KindAPIKey, "WithAPIKey", "WT15_API_KEY", "api_key"},
		{credentials.KindMetricsToken, "WithMetricsToken", "WT15_METRICS_TOKEN", "metrics_token"},
		{credentials.KindLogsToken, "WithLogsToken", "WT15_LOGS_TOKEN", "logs_token"},
	}
	if _, err := c.Me(context.Background()); err == nil || !strings.Contains(err.Error(), "WithAPIKey") || !strings.Contains(err.Error(), "WT15_API_KEY") {
		t.Fatalf("Me with no API key: %v", err)
	} else {
		_ = asConfigError(t, err)
	}
	if _, err := c.Ingest.Metrics.Push(context.Background(), []MetricPoint{{Metric: "m", MetricType: MetricTypeCount}}); err == nil || !strings.Contains(err.Error(), "WithMetricsToken") || !strings.Contains(err.Error(), "WT15_METRICS_TOKEN") {
		t.Fatalf("a metric push with no token: %v", err)
	} else {
		_ = asConfigError(t, err)
	}
	if _, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: "m"}}); err == nil || !strings.Contains(err.Error(), "WithLogsToken") || !strings.Contains(err.Error(), "WT15_LOGS_TOKEN") {
		t.Fatalf("a log push with no token: %v", err)
	} else {
		_ = asConfigError(t, err)
	}
	for _, tc := range cases {
		_, err := c.core.credential(context.Background(), tc.kind)
		ce := asConfigError(t, err)
		if ce.Option != tc.option || ce.Variable != tc.variable {
			t.Errorf("%s: option %q variable %q", tc.kind, ce.Option, ce.Variable)
		}
		for _, want := range []string{tc.option, tc.variable, tc.shortName} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q lacks %q", tc.kind, err.Error(), want)
			}
		}
	}
}

// C2: WithEnvironment reads the five variables; an empty one is not given; the later option wins.
func TestC2EnvironmentOptionOrder(t *testing.T) {
	t.Setenv("WT15_API_KEY", testKey())
	t.Setenv("WT15_METRICS_TOKEN", testMetricsToken)
	t.Setenv("WT15_LOGS_TOKEN", "")
	t.Setenv("WT15_API_URL", "https://api.example.test/v1/")
	t.Setenv("WT15_INGEST_URL", "https://ingest.example.test")
	c := mustClient(t, option.WithLogsToken(testLogsToken), option.WithEnvironment())
	if c.core.secrets.apiKey != testKey() || c.core.secrets.metricsToken != testMetricsToken {
		t.Fatal("the key and the metric token are not read from the environment")
	}
	if c.core.secrets.logsToken != testLogsToken {
		t.Fatal("an empty variable replaced a value given before it")
	}
	if c.core.apiURL != "https://api.example.test/v1" || c.core.ingestURL != "https://ingest.example.test" {
		t.Fatalf("urls: %q %q", c.core.apiURL, c.core.ingestURL)
	}
	later := mustClient(t, option.WithEnvironment(), option.WithAPIURL("https://later.example.test/v1"))
	if later.core.apiURL != "https://later.example.test/v1" {
		t.Fatal("an option after WithEnvironment did not win")
	}
	if c2 := mustClient(t, option.WithAPIKey(testKey())); c2.core.secrets.metricsToken != "" {
		t.Fatal("NewClient read the environment without WithEnvironment")
	}
}

// C3: the credential shapes, the trimming, the wrong slot and the masked messages.
func TestC3CredentialShapes(t *testing.T) {
	good := testKey()
	if !IsAPIKey(good) || !credentials.IsAPIKey(good) {
		t.Fatal("the test key is not accepted")
	}
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		return string(b)
	}
	bad := []string{
		"wt15AK_" + good[7:], good[:76], good + "0", good[:7] + strings.ToUpper(good[7:71]) + good[71:], good[:76] + "_",
		flip(good, 20), flip(good, 76),
	}
	for _, v := range bad {
		_, err := NewClient(option.WithAPIKey(v))
		ce := asConfigError(t, err)
		if ce.Option != "WithAPIKey" {
			t.Errorf("%q: option %q", v, ce.Option)
		}
		if strings.Contains(err.Error(), v) && len(v) > 17 {
			t.Errorf("the message carries the key: %v", err)
		}
	}
	_, err := NewClient(option.WithAPIKey(flip(good, 76)))
	if !strings.Contains(err.Error(), "wt15ak_…") || strings.Contains(err.Error(), good[7:60]) {
		t.Errorf("the message must show wt15ak_ and four characters only: %v", err)
	}
	// tokens: padding trimmed, 63 and 65 characters, upper case, no prefix refused
	if c := mustClient(t, option.WithMetricsToken(" "+testMetricsToken+" "), option.WithLogsToken("\n"+testLogsToken+"\t")); c.core.secrets.metricsToken != testMetricsToken || c.core.secrets.logsToken != testLogsToken {
		t.Fatal("padded tokens are not trimmed")
	}
	for _, v := range []string{testMetricsToken[:70], testMetricsToken + "0", "wt15ms_" + strings.ToUpper(testMetricsToken[7:]), testMetricsToken[7:]} {
		if _, err := NewClient(option.WithMetricsToken(v)); err == nil {
			t.Errorf("%q accepted as a metric token", v)
		}
	}
	for _, v := range []string{testLogsToken[:70], testLogsToken + "0", "wt15ls_" + strings.ToUpper(testLogsToken[7:]), testLogsToken[7:]} {
		if _, err := NewClient(option.WithLogsToken(v)); err == nil {
			t.Errorf("%q accepted as a log token", v)
		}
	}
	// blank is absent
	if c := mustClient(t, option.WithAPIKey(" \t\n"), option.WithMetricsToken("")); c.core.secrets.apiKey != "" || c.core.secrets.metricsToken != "" {
		t.Fatal("a blank credential is not absent")
	}
	// the wrong slot
	cases := []struct {
		o        option.RequestOption
		has      []string
		whole    string
		wantOpts string
	}{
		{option.WithAPIKey(testMetricsToken), []string{"metric source token", "WT15_METRICS_TOKEN"}, testMetricsToken, "WithAPIKey"},
		{option.WithMetricsToken(testLogsToken), []string{"log source token", "WT15_LOGS_TOKEN"}, testLogsToken, "WithMetricsToken"},
		{option.WithLogsToken(good), []string{"API key", "WT15_API_KEY"}, good, "WithLogsToken"},
	}
	for _, tc := range cases {
		_, err := NewClient(tc.o)
		ce := asConfigError(t, err)
		if ce.Option != tc.wantOpts {
			t.Errorf("option %q, want %q", ce.Option, tc.wantOpts)
		}
		for _, h := range tc.has {
			if !strings.Contains(err.Error(), h) {
				t.Errorf("%q lacks %q", err.Error(), h)
			}
		}
		if strings.Contains(err.Error(), tc.whole) {
			t.Errorf("the message carries the credential: %v", err)
		}
	}
	// WithMetricsTokenFunc: resolved when needed, kept 300 seconds, forgotten on request
	calls := 0
	fc := &stepClock{now: time.Unix(1_800_000_000, 0)}
	c := mustClient(t, option.WithMetricsTokenFunc(func(context.Context) (string, error) { calls++; return testMetricsToken, nil }), withClock(fc))
	if calls != 0 {
		t.Fatal("the token function ran before any push")
	}
	for i := 0; i < 2; i++ {
		if tok, err := c.core.credential(context.Background(), credentials.KindMetricsToken); err != nil || tok != testMetricsToken {
			t.Fatalf("token %q err %v", tok, err)
		}
	}
	if calls != 1 {
		t.Fatalf("the token was fetched %d times within 300 seconds", calls)
	}
	fc.now = fc.now.Add(301 * time.Second)
	if _, err := c.core.credential(context.Background(), credentials.KindMetricsToken); err != nil || calls != 2 {
		t.Fatalf("after 301 seconds: calls %d err %v", calls, err)
	}
	c.core.secrets.forgetMetrics()
	if _, err := c.core.credential(context.Background(), credentials.KindMetricsToken); err != nil || calls != 3 {
		t.Fatalf("after forgetting: calls %d err %v", calls, err)
	}
	malformed := mustClient(t, option.WithMetricsTokenFunc(func(context.Context) (string, error) { return "nope", nil }))
	if _, err := malformed.core.credential(context.Background(), credentials.KindMetricsToken); err == nil {
		t.Fatal("a malformed token from the function was accepted")
	} else {
		_ = asConfigError(t, err)
	}
}

// C4: PHP's URL cases.
func TestC4URLs(t *testing.T) {
	ok := map[string]string{
		"http://127.0.0.1:8080/v1": "http://127.0.0.1:8080/v1", "http://localhost/v1": "http://localhost/v1", "http://[::1]:8080/v1": "http://[::1]:8080/v1",
		"https://example.com/v1/": "https://example.com/v1", "https://example.com/wt15": "https://example.com/wt15",
	}
	for in, want := range ok {
		got, err := baseURL(in, "WithAPIURL")
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"http://example.com/v1", "https://user:pass@example.com/v1", "https://example.com/v1?x=1", "https://example.com/v1#frag", "not a url", "", "ftp://example.com"} {
		_, err := baseURL(in, "WithAPIURL")
		if err == nil {
			t.Errorf("%q accepted", in)
			continue
		}
		if err.Option != "WithAPIURL" {
			t.Errorf("%q: option %q", in, err.Option)
		}
	}
	if _, err := NewClient(option.WithIngestURL("http://example.com")); err == nil || !strings.Contains(err.Error(), "WithIngestURL") {
		t.Errorf("a bad ingest URL is not named: %v", err)
	}
}

// C5: no print of a client shows a credential.
func TestC5NoCredentialIsEverPrinted(t *testing.T) {
	secretsList := []string{testKey(), testMetricsToken, testLogsToken, hexBody, testMetricsToken[7:], testLogsToken[7:]}
	c := mustClient(t, option.WithAPIKey(testKey()), option.WithMetricsToken(testMetricsToken), option.WithLogsToken(testLogsToken))
	holder := struct {
		Name   string
		Client *Client
	}{"holder", c}
	var prints []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
		prints = append(prints, fmt.Sprintf(verb, c), fmt.Sprintf(verb, *c), fmt.Sprintf(verb, holder))
	}
	prints = append(prints, fmt.Sprint(c), fmt.Sprintln(c))
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("client", "c", c)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("client", "c", c)
	prints = append(prints, text.String(), js.String())
	m, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	prints = append(prints, string(m))
	m2, err := json.Marshal(holder)
	if err != nil {
		t.Fatal(err)
	}
	prints = append(prints, string(m2))
	for _, p := range prints {
		for _, s := range secretsList {
			if strings.Contains(p, s) {
				t.Fatalf("a print carries a credential %q: %s", s[:10], p)
			}
		}
	}
	d := fmt.Sprintf("%+v", c)
	for _, masked := range []string{"wt15ak_…", "wt15ms_…" + testMetricsToken[len(testMetricsToken)-4:], "wt15ls_…" + testLogsToken[len(testLogsToken)-4:]} {
		if !strings.Contains(d, masked) {
			t.Errorf("%q lacks the masked form %q", d, masked)
		}
	}
	var nilClient *Client
	if got := fmt.Sprintf("%v", nilClient); !strings.Contains(got, "nil") {
		t.Errorf("a nil client prints %q", got)
	}
}

// C6: bounds, the application info, and a client option given to a call.
func TestC6Bounds(t *testing.T) {
	cases := []struct {
		o      option.RequestOption
		option string
	}{
		{option.WithRequestTimeout(0), "WithRequestTimeout"}, {option.WithRequestTimeout(301 * time.Second), "WithRequestTimeout"},
		{option.WithConnectTimeout(0), "WithConnectTimeout"}, {option.WithConnectTimeout(20 * time.Second), "WithConnectTimeout"},
		{option.WithMaxRetries(-1), "WithMaxRetries"}, {option.WithMaxRetries(11), "WithMaxRetries"},
		{option.WithAppInfo("acme billing"), "WithAppInfo"}, {option.WithFramework("Gin", "1"), "WithFramework"}, {option.WithFramework("gin", "1 1"), "WithFramework"},
	}
	for _, tc := range cases {
		_, err := NewClient(tc.o)
		if ce := asConfigError(t, err); ce.Option != tc.option {
			t.Errorf("%s: option %q (%v)", tc.option, ce.Option, err)
		}
	}
	for _, o := range []option.RequestOption{option.WithRequestTimeout(300 * time.Second), option.WithMaxRetries(0), option.WithMaxRetries(10), option.WithAppInfo("acme-billing/2.1"), option.WithFramework("gin", "1.11.0")} {
		if _, err := NewClient(o); err != nil {
			t.Errorf("%s refused: %v", o.Name(), err)
		}
	}
	c := mustClient(t)
	clientOnly := []option.RequestOption{option.WithAPIKey(testKey()), option.WithMetricsToken(testMetricsToken), option.WithLogsToken(testLogsToken), option.WithAPIURL("https://x.test"),
		option.WithIngestURL("https://x.test"), option.WithEnvironment(), option.WithHTTPClient(nil), option.WithConnectTimeout(time.Second), option.WithLogger(slog.Default()),
		option.WithAppInfo("a/1"), option.WithFramework("gin", "1"), option.WithMetricsTokenFunc(nil), withClock(&stepClock{})}
	for _, o := range clientOnly {
		_, err := c.core.settings([]option.RequestOption{o})
		ce := asConfigError(t, err)
		if ce.Option != o.Name() {
			t.Errorf("%s: option %q", o.Name(), ce.Option)
		}
	}
	s, err := c.core.settings([]option.RequestOption{option.WithRequestTimeout(5 * time.Second), option.WithMaxRetries(0), option.WithIdempotencyKey("abc-123")})
	if err != nil || s.timeout != 5*time.Second || s.retries != 0 || s.idempotencyKey != "abc-123" {
		t.Fatalf("settings: %+v %v", s, err)
	}
	for _, key := range []string{"has space", strings.Repeat("k", 256), "naïve"} {
		if _, err := c.core.settings([]option.RequestOption{option.WithIdempotencyKey(key)}); err == nil {
			t.Errorf("key %q accepted", key)
		}
	}
}
