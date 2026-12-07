package wt15slog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const (
	testKey       = "wt15ak_77db32f1ae8bff905ba26bea5c6ea364db4b6972a77cd6acdb3a8517ae0982fe2do6eY"
	testLogsToken = "wt15ls_f4095b1db561c82621c0dd7ac3739623e331f12ee5d08d84400de1da6adb2d84"
)

// stub is an in-memory ingest endpoint: a RoundTripper recording every push and answering as scripted.
type stub struct {
	mu     sync.Mutex
	pushes []push
	behave func(n int, r *http.Request) (*http.Response, error)
}

type push struct {
	key   string
	lines []map[string]string
}

func (s *stub) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	var env struct {
		Lines []map[string]any `json:"lines"`
	}
	if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
		plain, _ := io.ReadAll(zr)
		dec := json.NewDecoder(bytes.NewReader(plain))
		dec.UseNumber()
		_ = dec.Decode(&env)
	}
	lines := make([]map[string]string, len(env.Lines))
	for i, l := range env.Lines {
		lines[i] = map[string]string{}
		for k, v := range l {
			lines[i][k] = fmt.Sprint(v)
		}
	}
	s.mu.Lock()
	s.pushes = append(s.pushes, push{key: r.Header.Get("Idempotency-Key"), lines: lines})
	n := len(s.pushes)
	behave := s.behave
	s.mu.Unlock()
	if behave != nil {
		if resp, err := behave(n, r); resp != nil || err != nil {
			return resp, err
		}
	}
	return response(r, 200, fmt.Sprintf(`{"status":"success","data":{"accepted":true,"lines":%d,"batch_id":"b%d"}}`, len(env.Lines), n)), nil
}

func response(r *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func (s *stub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pushes)
}

func (s *stub) all() []push {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]push(nil), s.pushes...)
}

// stepClock is a clock the test moves: Sleep records and advances it.
type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func withClock(c requestconfig.Clock) option.RequestOption {
	return requestconfig.NewOption("withClock", true, func(cfg *requestconfig.RequestConfig) error {
		cfg.Clock = c
		return nil
	})
}

// newClient builds a client on the stub with a logs token, the given clock (the real one when nil) and extra options.
func newClient(t *testing.T, s *stub, clock requestconfig.Clock, extra ...option.RequestOption) *watchtower15.Client {
	t.Helper()
	opts := []option.RequestOption{option.WithAPIKey(testKey), option.WithLogsToken(testLogsToken), option.WithIngestURL("https://ingest.example.test"), option.WithHTTPClient(&http.Client{Transport: s})}
	if clock != nil {
		opts = append(opts, withClock(clock))
	}
	c, err := watchtower15.NewClient(append(opts, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// manual is a ManualFlush handler with a breaker of its own, so no test sees another's stops.
func manual(t *testing.T, c *watchtower15.Client, o Options) *Handler {
	t.Helper()
	o.ManualFlush = true
	h := NewHandler(c, &o)
	h.sh.breaker = newBreaker()
	return h
}

// watchtowerClientWithoutLogsToken builds a client with an API key only.
func watchtowerClientWithoutLogsToken(s *stub) (*watchtower15.Client, error) {
	return watchtower15.NewClient(option.WithAPIKey(testKey), option.WithIngestURL("https://ingest.example.test"), option.WithHTTPClient(&http.Client{Transport: s}))
}
