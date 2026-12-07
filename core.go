package watchtower15

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
	"github.com/watchtower15/watchtower15-go/v2/internal/useragent"
)

var (
	appInfoShape   = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._+-]+$`)
	frameworkName  = regexp.MustCompile(`^[a-z0-9-]+$`)
	frameworkShape = regexp.MustCompile(`^[0-9A-Za-z.+-]+$`)
)

// tokenMemo is how long a metric token a WithMetricsTokenFunc returned is kept once valid.
const tokenMemo = 300 * time.Second

// secrets holds the credentials. It lives behind a pointer, in an unexported field of the client's core, so no print of a client shows one.
type secrets struct {
	apiKey       string
	metricsToken string
	logsToken    string
	metricsFunc  func(context.Context) (string, error)

	mu        sync.Mutex
	memo      string
	memoUntil time.Time
}

// core is what a client resolves from its options: the credentials, the bounds, the transport and the clock. A runner, an aggregator and a log handler share it.
type core struct {
	secrets        *secrets
	apiURL         string
	ingestURL      string
	timeout        time.Duration
	connectTimeout time.Duration
	maxRetries     int
	httpClient     *http.Client
	clock          requestconfig.Clock
	logger         *slog.Logger
	userAgent      string
	appInfo        string
	framework      string
	maxRetryWait   time.Duration
	// randFloat replaces the random source of the retry jitter in tests.
	randFloat func() float64
}

// newCore applies PHP's checks in PHP's order: the bounds, the application name, the credentials, then the URLs.
func newCore(cfg *requestconfig.RequestConfig) (*core, error) {
	h := house()
	timeout := seconds(h.Client.TimeoutS)
	if cfg.RequestTimeoutSet {
		timeout = cfg.RequestTimeout
	}
	if timeout <= 0 || timeout > seconds(h.Client.Bounds.Timeout.Max) {
		return nil, configError("WithRequestTimeout", "", "the request timeout must be above 0 and at most "+itoa(int(h.Client.Bounds.Timeout.Max))+" seconds")
	}
	connect := seconds(h.Client.ConnectTimeoutS)
	if cfg.ConnectTimeoutSet {
		connect = cfg.ConnectTimeout
	}
	if connect <= 0 || connect > timeout {
		return nil, configError("WithConnectTimeout", "", "the connect timeout must be above 0 and not above the request timeout")
	}
	retries := h.Client.MaxRetries
	if cfg.MaxRetriesSet {
		retries = cfg.MaxRetries
	}
	if retries < h.Client.Bounds.MaxRetries.Min || retries > h.Client.Bounds.MaxRetries.Max {
		return nil, configError("WithMaxRetries", "", "the maximum retries must be between "+itoa(h.Client.Bounds.MaxRetries.Min)+" and "+itoa(h.Client.Bounds.MaxRetries.Max))
	}
	if cfg.AppInfo != "" && !appInfoShape.MatchString(cfg.AppInfo) {
		return nil, configError("WithAppInfo", "", "the application info must look like name/version, with letters, digits and ._+- only")
	}
	framework := ""
	if cfg.Framework != "" || cfg.FrameworkVersion != "" {
		if !frameworkName.MatchString(cfg.Framework) || !frameworkShape.MatchString(cfg.FrameworkVersion) {
			return nil, configError("WithFramework", "", "the framework name or version has an invalid form")
		}
		framework = cfg.Framework + "/" + cfg.FrameworkVersion
	}

	s := &secrets{metricsFunc: cfg.MetricsTokenFunc}
	var p *credentials.Problem
	if s.apiKey, p = credentials.Check(cfg.APIKey, credentials.KindAPIKey); p != nil {
		return nil, configError(p.Option, p.Variable, p.Reason)
	}
	if s.metricsToken, p = credentials.Check(cfg.MetricsToken, credentials.KindMetricsToken); p != nil {
		return nil, configError(p.Option, p.Variable, p.Reason)
	}
	if s.logsToken, p = credentials.Check(cfg.LogsToken, credentials.KindLogsToken); p != nil {
		return nil, configError(p.Option, p.Variable, p.Reason)
	}

	apiURL, ingestURL := cfg.APIURL, cfg.IngestURL
	if apiURL == "" {
		apiURL = h.Client.APIURL
	}
	if ingestURL == "" {
		ingestURL = h.Client.IngestURL
	}
	apiURL, err := baseURL(apiURL, "WithAPIURL")
	if err != nil {
		return nil, err
	}
	ingestURL, err = baseURL(ingestURL, "WithIngestURL")
	if err != nil {
		return nil, err
	}

	clock := cfg.Clock
	if clock == nil {
		clock = requestconfig.RealClock()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &core{
		secrets:        s,
		apiURL:         apiURL,
		ingestURL:      ingestURL,
		timeout:        timeout,
		connectTimeout: connect,
		maxRetries:     retries,
		httpClient:     transport.NewClient(cfg.HTTPClient, connect),
		clock:          clock,
		logger:         logger,
		userAgent:      useragent.Build(Version, runtime.Version(), framework, cfg.AppInfo),
		appInfo:        cfg.AppInfo,
		framework:      framework,
		maxRetryWait:   cfg.MaxRetryWait,
	}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// baseURL checks a base URL as PHP's baseUrl() does: https, or http for loopback; no user-info, query or fragment; a trailing slash dropped.
func baseURL(raw, option string) (string, *ConfigError) {
	text := strings.TrimSpace(raw)
	u, err := url.Parse(text)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", configError(option, "", "the URL given to option."+option+" is not a URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch strings.ToLower(u.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		if scheme != "https" && scheme != "http" {
			return "", configError(option, "", "the URL given to option."+option+" must use https (http is accepted for localhost, 127.0.0.1 and [::1] only)")
		}
	default:
		if scheme != "https" {
			return "", configError(option, "", "the URL given to option."+option+" must use https (http is accepted for localhost, 127.0.0.1 and [::1] only)")
		}
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(text, "?") || strings.Contains(text, "#") {
		return "", configError(option, "", "the URL given to option."+option+" must not carry user-info, a query or a fragment")
	}
	return strings.TrimRight(text, "/"), nil
}

// missing is the refusal of a call that needs a credential the client was not given.
func missing(kind string) *ConfigError {
	slot := credentials.Slots[kind]
	what := map[string]string{credentials.KindAPIKey: "an API key", credentials.KindMetricsToken: "a metric source token", credentials.KindLogsToken: "a log source token"}[kind]
	extra := ""
	if kind == credentials.KindMetricsToken {
		extra = " (or option.WithMetricsTokenFunc)"
	}
	return configError(slot.Option, slot.Variable, "this call needs "+what+" ("+kind+"): give option."+slot.Option+extra+" or set "+slot.Variable)
}

// credential returns the credential a call needs, or the *ConfigError naming the option and the variable.
func (c *core) credential(ctx context.Context, kind string) (string, error) {
	s := c.secrets
	switch kind {
	case credentials.KindAPIKey:
		if s.apiKey == "" {
			return "", missing(kind)
		}
		return s.apiKey, nil
	case credentials.KindLogsToken:
		if s.logsToken == "" {
			return "", missing(kind)
		}
		return s.logsToken, nil
	}
	if s.metricsFunc == nil {
		if s.metricsToken == "" {
			return "", missing(kind)
		}
		return s.metricsToken, nil
	}
	return s.resolveMetrics(ctx, c.clock.Now())
}

func (s *secrets) resolveMetrics(ctx context.Context, now time.Time) (string, error) {
	s.mu.Lock()
	if s.memo != "" && now.Before(s.memoUntil) {
		tok := s.memo
		s.mu.Unlock()
		return tok, nil
	}
	s.mu.Unlock()
	raw, err := s.metricsFunc(ctx)
	if err != nil {
		return "", configError("WithMetricsTokenFunc", credentials.Slots[credentials.KindMetricsToken].Variable, "the metric source token function failed: "+err.Error())
	}
	tok, p := credentials.Check(raw, credentials.KindMetricsToken)
	if p != nil {
		return "", configError("WithMetricsTokenFunc", p.Variable, "the metric source token function returned a value that is refused: "+p.Reason)
	}
	if tok == "" {
		return "", missing(credentials.KindMetricsToken)
	}
	s.mu.Lock()
	s.memo = tok
	s.memoUntil = now.Add(tokenMemo)
	s.mu.Unlock()
	return tok, nil
}

// forgetMetrics drops the remembered metric token, after the API refused it.
func (s *secrets) forgetMetrics() {
	s.mu.Lock()
	s.memo = ""
	s.memoUntil = time.Time{}
	s.mu.Unlock()
}

// logsTokenHash is the SHA-256 of the logs token in hex, "" when there is none.
func (c *core) logsTokenHash() string {
	if c.secrets.logsToken == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(c.secrets.logsToken))
	return hex.EncodeToString(sum[:])
}

// describe is the masked form of the configuration, the one every print of a client shows.
func (c *core) describe() map[string]any {
	mask := func(v string) string {
		if v == "" {
			return ""
		}
		return credentials.Mask(v)
	}
	return map[string]any{
		"api_key":         mask(c.secrets.apiKey),
		"metrics_token":   mask(c.secrets.metricsToken),
		"logs_token":      mask(c.secrets.logsToken),
		"api_url":         c.apiURL,
		"ingest_url":      c.ingestURL,
		"timeout":         c.timeout.String(),
		"connect_timeout": c.connectTimeout.String(),
		"max_retries":     c.maxRetries,
		"app_info":        c.appInfo,
	}
}

// request is one HTTP request the SDK sends: what an operation, a push or a check hands to the transport.
type request struct {
	op     string
	method string
	url    string
	header http.Header
	body   []byte
}

// attempt sends a request once, with the SDK's headers: the User-Agent and Accept, and the bearer when the credential is not "". A failure to get an answer is a
// *ConnectionError.
func (c *core) attempt(ctx context.Context, req *request, bearer string, timeout time.Duration) (*transport.Result, error) {
	h := make(http.Header, len(req.header)+3)
	for k, vs := range req.header {
		h[k] = append([]string(nil), vs...)
	}
	h.Set("User-Agent", c.userAgent)
	h.Set("Accept", "application/json")
	if bearer != "" {
		h.Set("Authorization", "Bearer "+bearer)
	}
	res, err := transport.Do(requestconfig.WithOperation(ctx, req.op), c.httpClient, req.method, req.url, h, req.body, timeout)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) {
			return nil, &ConnectionError{Op: req.op, Sent: te.Sent, TooLarge: te.TooLarge, err: te.Err}
		}
		return nil, &ConnectionError{Op: req.op, err: err}
	}
	return res, nil
}
