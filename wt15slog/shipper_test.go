package wt15slog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

var t0 = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

func answerWith(code int, body string, header ...string) func(int, *http.Request) (*http.Response, error) {
	return func(_ int, r *http.Request) (*http.Response, error) {
		resp := response(r, code, body)
		for i := 0; i+1 < len(header); i += 2 {
			resp.Header.Set(header[i], header[i+1])
		}
		return resp, nil
	}
}

func problem(code int, c string) string {
	return fmt.Sprintf(`{"status":"failure","message":"x","data":{"code":%q}}`, c)
}

// shipFixture is a handler on a stub with a clock the test moves and a JSON logger the client's reports go to.
type shipFixture struct {
	s     *stub
	clock *stepClock
	logs  *bytes.Buffer
	h     *Handler
}

func newFixture(t *testing.T, behave func(int, *http.Request) (*http.Response, error)) *shipFixture {
	t.Helper()
	f := &shipFixture{s: &stub{behave: behave}, clock: &stepClock{now: t0}, logs: &bytes.Buffer{}}
	c := newClient(t, f.s, f.clock, option.WithLogger(slog.New(slog.NewJSONHandler(f.logs, nil))))
	f.h = manual(t, c, Options{})
	return f
}

func (f *shipFixture) log(n int) {
	l := slog.New(f.h)
	for i := 0; i < n; i++ {
		l.Info(fmt.Sprintf("line %d", i))
	}
}

func (f *shipFixture) reports() []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if strings.Contains(l, `"wt15_report":true`) {
			out = append(out, l)
		}
	}
	return out
}

// L5: PHP's reasons table, one case per failure.
func TestL5Reasons(t *testing.T) {
	cases := []struct {
		name     string
		behave   func(int, *http.Request) (*http.Response, error)
		reason   string
		sendsTwo bool
		hold     bool
		until    bool
	}{
		{"log volume stop", answerWith(429, problem(429, "log_volume_limit_reached"), "Retry-After", "120"), "volume_limit", false, true, true},
		{"throttle hold", answerWith(429, problem(429, "rate_limited"), "Retry-After", "30"), "rate_limited", false, true, true},
		{"connection", func(int, *http.Request) (*http.Response, error) { return nil, errors.New("reset") }, "connection", true, true, true},
		{"403", answerWith(403, problem(403, "forbidden")), "rejected_403", false, true, true},
		{"5xx after its retry", answerWith(500, problem(500, "boom")), "rejected_500", true, true, true},
		{"3xx", answerWith(302, ""), "rejected_302", false, false, false},
		{"404", answerWith(404, problem(404, "not_found")), "rejected_404", false, false, false},
		{"422", answerWith(422, problem(422, "invalid")), "rejected_422", false, false, false},
		{"internal", func(int, *http.Request) (*http.Response, error) { panic("boom") }, "internal", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.behave)
			f.log(3)
			rep := f.h.Flush(context.Background())
			if rep.LinesSent != 0 || rep.NotSent[tc.reason] != 3 {
				t.Fatalf("%+v", rep)
			}
			if tc.sendsTwo && f.s.count() != 2 || !tc.sendsTwo && f.s.count() > 1 {
				t.Fatalf("%d pushes", f.s.count())
			}
			entry, held := f.h.sh.breaker.Read(f.h.sh.info.LogsTokenHash)
			if held != tc.hold || (held && entry.UntilMs <= t0.UnixMilli()) {
				t.Fatalf("breaker %+v %v", entry, held)
			}
			reports := f.reports()
			if len(reports) != 1 || !strings.Contains(reports[0], `"level":"WARN"`) || !strings.Contains(reports[0], `"wt15_sdk":true`) || !strings.Contains(reports[0], `"wt15_lines":{"`+tc.reason+`":3}`) ||
				strings.Contains(reports[0], "wt15_until") != tc.until {
				t.Fatalf("reports %v", reports)
			}
			if strings.Contains(f.logs.String(), testLogsToken) {
				t.Fatal("a token in the report")
			}
			// while held, the next flush sends nothing
			if tc.hold {
				before := f.s.count()
				f.log(2)
				again := f.h.Flush(context.Background())
				if f.s.count() != before || (again.NotSent["held"]+again.NotSent["volume_limit"]) != 2 {
					t.Fatalf("%+v after %d pushes", again, f.s.count())
				}
			}
		})
	}
	// the stop's end: Retry-After, else resumes_at, capped at an hour
	f := newFixture(t, answerWith(429, `{"status":"failure","message":"x","data":{"code":"log_volume_limit_reached","resumes_at":`+fmt.Sprint(t0.Add(30*time.Minute).UnixMilli())+`}}`))
	f.log(1)
	f.h.Flush(context.Background())
	if e, _ := f.h.sh.breaker.Read(f.h.sh.info.LogsTokenHash); e.UntilMs != t0.Add(30*time.Minute).UnixMilli() || e.Reason != "volume_limit" {
		t.Fatalf("%+v", e)
	}
	g := newFixture(t, answerWith(429, `{"status":"failure","message":"x","data":{"code":"log_volume_limit_reached","resumes_at":`+fmt.Sprint(t0.Add(48*time.Hour).UnixMilli())+`}}`))
	g.log(1)
	g.h.Flush(context.Background())
	if e, _ := g.h.sh.breaker.Read(g.h.sh.info.LogsTokenHash); e.UntilMs != t0.Add(time.Hour).UnixMilli() {
		t.Fatalf("%+v", e)
	}
	// a standing condition is reported at most hourly
	n := newFixture(t, answerWith(404, problem(404, "not_found")))
	for i := 0; i < 3; i++ {
		n.log(1)
		n.h.Flush(context.Background())
	}
	if len(n.reports()) != 1 {
		t.Fatalf("%d reports within the hour", len(n.reports()))
	}
	n.clock.advance(61 * time.Minute)
	n.log(1)
	n.h.Flush(context.Background())
	if len(n.reports()) != 2 {
		t.Fatalf("%d reports after the hour", len(n.reports()))
	}
	// no token: missing_token, standing
	empty := &stub{}
	c, err := watchtowerClientWithoutLogsToken(empty)
	if err != nil {
		t.Fatal(err)
	}
	h := manual(t, c, Options{})
	slog.New(h).Info("x")
	if rep := h.Flush(context.Background()); rep.NotSent["missing_token"] != 1 || empty.count() != 0 {
		t.Fatalf("%+v", rep)
	}
}

// L6: when a stop ends, one flush probes and another handler on the same token waits for it.
func TestL6Probe(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	f := newFixture(t, nil)
	f.s.behave = func(n int, r *http.Request) (*http.Response, error) {
		if n == 1 {
			return answerWith(429, problem(429, "log_volume_limit_reached"), "Retry-After", "5")(n, r)
		}
		once.Do(func() { close(started) })
		<-release
		return nil, nil
	}
	f.log(1)
	f.h.Flush(context.Background())
	f.clock.advance(6 * time.Second)
	// a second handler on the same client shares the process-wide breaker of the token
	second := manual(t, f.h.sh.client, Options{})
	second.sh.breaker = f.h.sh.breaker
	f.log(1)
	var wg sync.WaitGroup
	wg.Add(1)
	var probe FlushReport
	go func() {
		defer wg.Done()
		probe = f.h.Flush(context.Background())
	}()
	<-started
	slog.New(second).Info("waits")
	waiting := second.Flush(context.Background())
	close(release)
	wg.Wait()
	if waiting.LinesSent != 0 || waiting.NotSent["volume_limit"] != 1 || f.s.count() != 2 {
		t.Fatalf("the other flush: %+v after %d pushes", waiting, f.s.count())
	}
	if probe.LinesSent != 1 {
		t.Fatalf("probe %+v", probe)
	}
	if _, held := f.h.sh.breaker.Read(f.h.sh.info.LogsTokenHash); held {
		t.Fatal("the probe's success left the stop in place")
	}
	// the stop ended and the probe succeeded: the next flush sends
	slog.New(second).Info("goes")
	if rep := second.Flush(context.Background()); rep.LinesSent != 1 {
		t.Fatalf("%+v", rep)
	}
}

// L7: the client's own logger routed back into the handler: the report is dropped and nothing loops.
func TestL7NoLoop(t *testing.T) {
	var h *Handler
	fwd := &forward{}
	s := &stub{behave: answerWith(500, problem(500, "boom"))}
	clock := &stepClock{now: t0}
	c := newClient(t, s, clock, option.WithLogger(slog.New(fwd)))
	h = manual(t, c, Options{})
	fwd.set(h)
	slog.New(h).Info("one")
	rep := h.Flush(context.Background())
	if rep.NotSent["rejected_500"] != 1 {
		t.Fatalf("%+v", rep)
	}
	if again := h.Flush(context.Background()); again.LinesSent != 0 || len(again.NotSent) != 0 {
		t.Fatalf("the report came back as a line: %+v", again)
	}
	h.sh.mu.Lock()
	queued := len(h.sh.queue)
	h.sh.mu.Unlock()
	if queued != 0 {
		t.Fatalf("%d lines queued", queued)
	}
}

type forward struct {
	mu sync.Mutex
	h  slog.Handler
}

func (f *forward) set(h slog.Handler) {
	f.mu.Lock()
	f.h = h
	f.mu.Unlock()
}
func (f *forward) get() slog.Handler {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.h
}
func (f *forward) Enabled(context.Context, slog.Level) bool { return true }
func (f *forward) Handle(ctx context.Context, r slog.Record) error {
	if h := f.get(); h != nil {
		return h.Handle(ctx, r)
	}
	return nil
}
func (f *forward) WithAttrs([]slog.Attr) slog.Handler { return f }
func (f *forward) WithGroup(string) slog.Handler      { return f }

// L9: Close sends what is queued; a record after Close is dropped and counted.
func TestL9Close(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &stub{}
		h := NewHandler(newClient(t, s, nil), &Options{})
		slog.New(h).Info("queued")
		rep := h.Close(context.Background())
		if rep.LinesSent != 1 || s.count() != 1 {
			t.Fatalf("%+v", rep)
		}
		slog.New(h).Info("late")
		slog.New(h).Info("later")
		again := h.Close(context.Background())
		if again.LinesSent != 0 || again.NotSent["closed"] != 2 || s.count() != 1 {
			t.Fatalf("%+v", again)
		}
	})
}

// L10 (the report): a Flush after a failure says what was sent and what was not, by reason.
func TestL10FlushReport(t *testing.T) {
	f := newFixture(t, func(n int, r *http.Request) (*http.Response, error) {
		if n >= 2 {
			return answerWith(500, problem(500, "boom"))(n, r)
		}
		return nil, nil
	})
	f.log(1500)
	rep := f.h.Flush(context.Background())
	// the first chunk of 1,000 was accepted, the second failed after its retry
	if rep.LinesSent != 1000 || rep.NotSent["rejected_500"] != 500 || len(rep.NotSent) != 1 {
		t.Fatalf("%+v after %d pushes", rep, f.s.count())
	}
}

// L11: under ManualFlush nothing is sent while time passes; Flush sends 2,500 records as three chunks under three keys.
func TestL11ManualFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &stub{}
		h := manual(t, newClient(t, s, nil), Options{})
		if h.sh.stop != nil {
			t.Fatal("a goroutine was prepared")
		}
		logger := slog.New(h)
		for i := 0; i < 2500; i++ {
			logger.Info("line")
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if s.count() != 0 {
			t.Fatalf("%d pushes while time passed", s.count())
		}
		rep := h.Flush(context.Background())
		if rep.LinesSent != 2500 || s.count() != 3 {
			t.Fatalf("%+v after %d pushes", rep, s.count())
		}
		keys := map[string]bool{}
		for _, p := range s.all() {
			if !strings.HasPrefix(p.key, "wt15go-") {
				t.Fatalf("key %q", p.key)
			}
			keys[p.key] = true
		}
		if len(keys) != 3 {
			t.Fatalf("%d distinct keys", len(keys))
		}
	})
}
