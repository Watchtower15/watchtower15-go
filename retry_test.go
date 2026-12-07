package watchtower15

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const okBody = `{"data":{"ok":true}}`

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type reqRecord struct {
	method string
	header http.Header
	body   string
	query  string
}

type recorder struct {
	mu   sync.Mutex
	reqs []reqRecord
}

// add records the request and puts its body back, so a handler can read it too.
func (r *recorder) add(req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(b))
	r.mu.Lock()
	r.reqs = append(r.reqs, reqRecord{req.Method, req.Header.Clone(), string(b), req.URL.RawQuery})
	r.mu.Unlock()
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

// script serves the given handlers in turn (the last one repeats), recording every request.
func script(t *testing.T, handlers ...http.HandlerFunc) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		i := int(n.Add(1)) - 1
		if i >= len(handlers) {
			i = len(handlers) - 1
		}
		handlers[i](w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func status(code int, body string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

func problemBody(code int, c string) string {
	return `{"status":` + itoa(code) + `,"code":"` + c + `","detail":"d","request_id":"r1"}`
}

func testClient(t *testing.T, url string, extra ...option.RequestOption) (*Client, *stepClock) {
	t.Helper()
	fc := &stepClock{now: time.Unix(1_800_000_000, 0)}
	opts := append([]option.RequestOption{option.WithAPIKey(testKey()), option.WithMetricsToken(testMetricsToken), option.WithLogsToken(testLogsToken),
		option.WithAPIURL(url + "/v1"), option.WithIngestURL(url), withClock(fc)}, extra...)
	c := mustClient(t, opts...)
	c.core.randFloat = func() float64 { return 1 }
	return c, fc
}

func do(c *Client, spec sendSpec) (int, error) {
	s, err := c.core.settings(nil)
	if err != nil {
		return 0, err
	}
	spec.settings = s
	if spec.api == "" {
		spec.api = apiV1
	}
	if spec.method == "" {
		spec.method = http.MethodGet
	}
	if spec.credential == "" {
		spec.credential = credentials.KindAPIKey
	}
	if spec.policy == "" {
		spec.policy = policyRead
	}
	if spec.op == "" {
		spec.op = "test.op"
	}
	res, _, err := c.core.send(context.Background(), &spec)
	if err != nil {
		return 0, err
	}
	return res.Status, nil
}

// C12: a read is retried on a 502 and on a connection error, not on a 500 or a body that is too large.
func TestC12ReadRetries(t *testing.T) {
	srv, rec := script(t, status(502, "bad gateway"), status(200, okBody))
	c, fc := testClient(t, srv.URL)
	if st, err := do(c, sendSpec{url: srv.URL + "/v1/x"}); err != nil || st != 200 || rec.count() != 2 || len(fc.sleeps) != 1 {
		t.Fatalf("502 then 200: %d %v %d sends %v", st, err, rec.count(), fc.sleeps)
	}
	srv, rec = script(t, status(500, problemBody(500, "boom")), status(200, okBody))
	c, _ = testClient(t, srv.URL)
	_, err := do(c, sendSpec{url: srv.URL + "/v1/x"})
	if !errors.Is(err, ErrServer) || rec.count() != 1 {
		t.Fatalf("a 500: %v after %d sends", err, rec.count())
	}
	closer := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}
	srv, rec = script(t, closer, status(200, okBody))
	c, _ = testClient(t, srv.URL)
	if st, err := do(c, sendSpec{url: srv.URL + "/v1/x"}); err != nil || st != 200 || rec.count() != 2 {
		t.Fatalf("a connection error: %d %v %d sends", st, err, rec.count())
	}
	srv, rec = script(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("a"), 17<<20)) }, status(200, okBody))
	c, _ = testClient(t, srv.URL)
	_, err = do(c, sendSpec{url: srv.URL + "/v1/x"})
	if ce := asConnectionError(t, err); !ce.TooLarge || rec.count() != 1 {
		t.Fatalf("too large: %+v after %d sends", ce, rec.count())
	}
}

// C13: a keyed write is sent again on a 503, with the same bytes and the same key.
func TestC13KeyedWriteRetries(t *testing.T) {
	srv, rec := script(t, status(503, problemBody(503, "down")), status(503, problemBody(503, "down")), status(200, okBody))
	c, _ := testClient(t, srv.URL)
	h := http.Header{"Idempotency-Key": {"key-1"}, "Content-Type": {"application/json"}}
	if st, err := do(c, sendSpec{method: http.MethodPost, url: srv.URL + "/v1/x", header: h, body: []byte(`{"a":1}`), policy: policyIdempotentWrite}); err != nil || st != 200 {
		t.Fatalf("%d %v", st, err)
	}
	if rec.count() != 3 {
		t.Fatalf("%d sends", rec.count())
	}
	for _, r := range rec.reqs {
		if r.header.Get("Idempotency-Key") != "key-1" || r.body != `{"a":1}` {
			t.Fatalf("a retry changed the request: %+v", r)
		}
	}
	// a 500 is retried too for a keyed write, and the limit of retries stops it
	srv, rec = script(t, status(500, problemBody(500, "boom")))
	c, _ = testClient(t, srv.URL)
	_, err := do(c, sendSpec{method: http.MethodPost, url: srv.URL + "/v1/x", body: []byte("{}"), policy: policyIdempotentWrite})
	if !errors.Is(err, ErrServer) || rec.count() != 3 {
		t.Fatalf("a keyed write on 500: %v after %d sends", err, rec.count())
	}
}

// C14: an unkeyed write (connect only) is sent again only when the first attempt never reached the connection.
func TestC14ConnectOnly(t *testing.T) {
	var calls atomic.Int32
	failUnsent := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("dial: refused")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(okBody)), Request: r}, nil
	})
	c, _ := testClient(t, "https://api.example.test", option.WithHTTPClient(&http.Client{Transport: failUnsent}))
	if st, err := do(c, sendSpec{method: http.MethodPatch, url: "https://api.example.test/v1/x", policy: policyConnectOnly}); err != nil || st != 200 || calls.Load() != 2 {
		t.Fatalf("unsent: %d %v after %d calls", st, err, calls.Load())
	}
	calls.Store(0)
	failSent := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.WroteRequest != nil {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}
		return nil, errors.New("connection reset")
	})
	c, _ = testClient(t, "https://api.example.test", option.WithHTTPClient(&http.Client{Transport: failSent}))
	_, err := do(c, sendSpec{method: http.MethodPatch, url: "https://api.example.test/v1/x", policy: policyConnectOnly})
	if ce := asConnectionError(t, err); !ce.Sent || calls.Load() != 1 {
		t.Fatalf("sent: %+v after %d calls", ce, calls.Load())
	}
}

// C15: Retry-After in seconds is waited; one over 60 seconds is returned at once; an ingest 429 with none waits 60 seconds.
func TestC15RetryAfter(t *testing.T) {
	srv, rec := script(t, status(429, problemBody(429, "rate_limited"), "Retry-After", "2"), status(200, okBody))
	c, fc := testClient(t, srv.URL)
	if _, err := do(c, sendSpec{url: srv.URL + "/v1/x"}); err != nil || len(fc.sleeps) != 1 || fc.sleeps[0] != 2*time.Second || rec.count() != 2 {
		t.Fatalf("Retry-After 2: %v sleeps %v sends %d", err, fc.sleeps, rec.count())
	}
	srv, rec = script(t, status(429, problemBody(429, "rate_limited"), "Retry-After", "120"), status(200, okBody))
	c, fc = testClient(t, srv.URL)
	_, err := do(c, sendSpec{url: srv.URL + "/v1/x"})
	var e *Error
	if !errors.As(err, &e) || e.RetryAfter != 120*time.Second || len(fc.sleeps) != 0 || rec.count() != 1 {
		t.Fatalf("Retry-After 120: %v sleeps %v sends %d", err, fc.sleeps, rec.count())
	}
	srv, _ = script(t, status(429, `{"status":"failure","message":"slow","data":{"code":"throttled"}}`), status(200, `{"status":"success","data":{}}`))
	c, fc = testClient(t, srv.URL)
	if _, err := do(c, sendSpec{api: apiIngest, method: http.MethodPost, url: srv.URL + "/api/x", credential: credentials.KindMetricsToken, policy: policyIdempotentWrite, body: []byte("{}")}); err != nil ||
		len(fc.sleeps) != 1 || fc.sleeps[0] != 60*time.Second {
		t.Fatalf("ingest 429: %v sleeps %v", err, fc.sleeps)
	}
	// the daily limit and the log stop are never retried
	srv, rec = script(t, status(429, problemBody(429, "daily_limit_reached"), "Retry-After", "1"), status(200, okBody))
	c, _ = testClient(t, srv.URL)
	if _, err := do(c, sendSpec{url: srv.URL + "/v1/x"}); !errors.Is(err, ErrDailyLimit) || rec.count() != 1 {
		t.Fatalf("daily limit: %v after %d sends", err, rec.count())
	}
	// jitter stays within min(8 s, 0.5 s x 2^(n-1))
	c.core.randFloat = nil
	for n, limit := range map[int]time.Duration{1: 500 * time.Millisecond, 2: time.Second, 3: 2 * time.Second, 5: 8 * time.Second, 9: 8 * time.Second} {
		for i := 0; i < 50; i++ {
			if d := c.core.jitter(n); d < 0 || d > limit {
				t.Fatalf("jitter(%d) = %v, limit %v", n, d, limit)
			}
		}
	}
}

// C16: a context cancelled during a retry wait ends the call, wrapped, with no further send.
func TestC16CancelledDuringWait(t *testing.T) {
	srv, rec := script(t, status(503, problemBody(503, "down")), status(200, okBody))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, _ := testClient(t, srv.URL, withClock(&cancelClock{cancel: cancel}))
	s, _ := c.core.settings(nil)
	_, _, err := c.core.send(ctx, &sendSpec{api: apiV1, op: "test.op", method: http.MethodGet, url: srv.URL + "/v1/x", credential: credentials.KindAPIKey, policy: policyRead, settings: s})
	if !errors.Is(err, context.Canceled) || rec.count() != 1 {
		t.Fatalf("%v after %d sends", err, rec.count())
	}
}

type cancelClock struct{ cancel context.CancelFunc }

func (c *cancelClock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

func (c *cancelClock) Sleep(ctx context.Context, _ time.Duration) error {
	c.cancel()
	return ctx.Err()
}

// C17: WithResponseInto on a replayed write and on a list.
func TestC17ResponseInfo(t *testing.T) {
	srv, _ := script(t, status(200, okBody, "Idempotent-Replayed", "true", "X-Request-Id", "req-7", "X-RateLimit-Limit", "60", "X-RateLimit-Remaining", "59", "X-RateLimit-Reset", "1800000060"))
	c, _ := testClient(t, srv.URL)
	var info ResponseInfo
	s, err := c.core.settings([]option.RequestOption{option.WithResponseInto(&info)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.core.send(context.Background(), &sendSpec{api: apiV1, op: "public.x.write", method: http.MethodPost, url: srv.URL + "/v1/x", credential: credentials.KindAPIKey, policy: policyIdempotentWrite, settings: s}); err != nil {
		t.Fatal(err)
	}
	if !info.Replayed || info.RequestID != "req-7" || info.Operation != "public.x.write" || info.StatusCode != 200 || info.RateLimit == nil ||
		info.RateLimit.Limit != 60 || info.RateLimit.Remaining != 59 || info.RateLimit.ResetAt.Unix() != 1_800_000_060 || string(info.Body) != okBody {
		t.Fatalf("%+v rate %+v", info, info.RateLimit)
	}
	srv, _ = script(t, status(404, problemBody(404, "not_found"), "X-Request-Id", "req-8"))
	c, _ = testClient(t, srv.URL)
	var failed ResponseInfo
	s, _ = c.core.settings([]option.RequestOption{option.WithResponseInto(&failed)})
	_, _, err = c.core.send(context.Background(), &sendSpec{api: apiV1, op: "o", method: http.MethodGet, url: srv.URL + "/v1/x", credential: credentials.KindAPIKey, policy: policyRead, settings: s})
	if !errors.Is(err, ErrNotFound) || failed.StatusCode != 404 || failed.RequestID != "req-8" {
		t.Fatalf("an error answer: %v %+v", err, failed)
	}
	// nothing answered: left untouched
	untouched := ResponseInfo{StatusCode: 999}
	s, _ = c.core.settings([]option.RequestOption{option.WithResponseInto(&untouched), option.WithMaxRetries(0)})
	bad := mustClient(t, option.WithAPIKey(testKey()), option.WithAPIURL("http://127.0.0.1:1/v1"))
	if _, _, err := bad.core.send(context.Background(), &sendSpec{api: apiV1, op: "o", method: http.MethodGet, url: "http://127.0.0.1:1/v1/x", credential: credentials.KindAPIKey, policy: policyRead, settings: s}); err == nil || untouched.StatusCode != 999 {
		t.Fatalf("an unanswered call changed the info: %v %+v", err, untouched)
	}
}

// C18: a Deprecation or Sunset header is logged once per operation per process, at Warn, with wt15_sdk.
func TestC18DeprecationNotice(t *testing.T) {
	srv, _ := script(t, status(200, okBody, "Deprecation", "true", "Sunset", "Wed, 31 Dec 2026 00:00:00 GMT"))
	var logs bytes.Buffer
	c, _ := testClient(t, srv.URL, option.WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))))
	for i := 0; i < 2; i++ {
		if _, err := do(c, sendSpec{op: "public.old.thing", url: srv.URL + "/v1/x"}); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"level":"WARN"`) || !strings.Contains(lines[0], `"wt15_sdk":true`) || !strings.Contains(lines[0], "public.old.thing") {
		t.Fatalf("log: %q", logs.String())
	}
	if strings.Contains(logs.String(), testKey()) {
		t.Fatal("a credential in the log")
	}
}
