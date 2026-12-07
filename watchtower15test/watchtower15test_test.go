package watchtower15test_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
	"github.com/watchtower15/watchtower15-go/v2/watchtower15test"
	"github.com/watchtower15/watchtower15-go/v2/wt15slog"
)

// recordT is a testing.T that records what the code under test reports with Errorf instead of failing.
type recordT struct {
	*testing.T
	errs []string
}

func (r *recordT) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// T1: an ingest push answers the synthetic 200; a queued view its answer; an unqueued view fails the test and returns an error naming the operation.
func TestT1QueuedAndUnqueued(t *testing.T) {
	rt := &recordT{T: t}
	client, rec := watchtower15test.NewClient(rt)
	got, err := client.Ingest.Metrics.Push(context.Background(), []watchtower15.MetricPoint{{Metric: "a", MetricType: watchtower15.MetricTypeCount, Value: 1}})
	if err != nil || !got.Accepted || got.Count != 1 || got.Rejected[watchtower15.RejectionReasonTooOld] != 0 || len(got.Rejected) != 15 {
		t.Fatalf("%+v %v", got, err)
	}
	logs, err := client.Ingest.Logs.Push(context.Background(), []watchtower15.LogLine{{Message: "m"}, {Message: "n"}})
	if err != nil || !logs.Accepted || logs.Count != 2 {
		t.Fatalf("%+v %v", logs, err)
	}
	rec.Queue("public.domains.view", 200, watchtower15test.Envelope(map[string]any{"name": "example.com", "active": true}))
	view, err := client.Domains.View(context.Background(), "d-1", nil)
	if err != nil || view.Name != "example.com" || !view.Active {
		t.Fatalf("%+v %v", view, err)
	}
	if len(rt.errs) != 0 {
		t.Fatalf("a queued call failed the test: %v", rt.errs)
	}
	_, err = client.Domains.View(context.Background(), "d-1", nil)
	var conn *watchtower15.ConnectionError
	if !errors.As(err, &conn) || !strings.Contains(err.Error(), "public.domains.view") {
		t.Fatalf("%v", err)
	}
	if len(rt.errs) < 1 || !strings.Contains(rt.errs[0], `no answer is queued for the operation "public.domains.view"`) {
		t.Fatalf("the test was not failed: %v", rt.errs)
	}
	// queued answers go in order, an error answer is a connection error, a problem is an *Error
	rec.Queue("public.domains.view", 404, watchtower15test.Problem(404, "not_found", "no such domain"))
	if _, err := client.Domains.View(context.Background(), "d-2", nil); !errors.Is(err, watchtower15.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	rec.QueueError("public.domains.view", errors.New("down"))
	if _, err := client.Domains.View(context.Background(), "d-3", nil, option.WithMaxRetries(0)); !errors.Is(err, watchtower15.ErrConnection) {
		t.Fatalf("%v", err)
	}
	rec.AssertCalled(t, "public.domains.view", 6) // the unqueued view is sent three times: the client retries a connection error twice
	rec.AssertNotCalled(t, "public.servers.view")
	rec.AssertCalled(t, "ingest.metrics.push", 1)
}

// T2: recorded requests show Authorization masked and bodies gunzipped.
func TestT2RecordedRequests(t *testing.T) {
	client, rec := watchtower15test.NewClient(t)
	if _, err := client.Ingest.Metrics.Push(context.Background(), []watchtower15.MetricPoint{{Metric: "app.hits", MetricType: watchtower15.MetricTypeCount, Value: 2}}); err != nil {
		t.Fatal(err)
	}
	calls := rec.Calls()
	if len(calls) != 1 {
		t.Fatalf("%d calls", len(calls))
	}
	c := calls[0]
	auth := c.Header.Get("Authorization")
	if c.Operation != "ingest.metrics.push" || c.Method != "POST" || !strings.HasPrefix(auth, "Bearer wt15ms_…") || len(auth) > len("Bearer wt15ms_…")+4 {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(string(c.Body), `"metric":"app.hits"`) || !strings.HasPrefix(string(c.Body), `{"points":[`) {
		t.Fatalf("body %q", c.Body)
	}
	if strings.Contains(auth, "471bb0ad0f02") {
		t.Fatal("the token is in the header")
	}
}

// T3: an Aggregator and a handler on the fake, then Close: PushedPoints and PushedLines hold them.
func TestT3AggregatorAndHandler(t *testing.T) {
	client, rec := watchtower15test.NewClient(t)
	agg := watchtower15.NewAggregator(client, watchtower15.AggregatorOptions{ManualFlush: true})
	h := wt15slog.NewHandler(client, &wt15slog.Options{ManualFlush: true, Stream: "app"})
	agg.Increment("orders", 3)
	agg.Gauge("depth", 9)
	slog.New(h).Info("hello", "n", 1)
	h.Close(context.Background())
	agg.Close(context.Background())
	points := rec.PushedPoints()
	if len(points) != 2 {
		t.Fatalf("%+v", points)
	}
	byMetric := map[string]watchtower15test.Point{}
	for _, p := range points {
		byMetric[p.Metric] = p
	}
	if byMetric["orders"].Value != 3 || byMetric["orders"].MetricType != "count" || byMetric["depth"].Value != 9 || byMetric["depth"].MetricType != "level" || byMetric["orders"].RecordedAt.IsZero() {
		t.Fatalf("%+v", points)
	}
	lines := rec.PushedLines()
	if len(lines) != 1 || lines[0].Message != `hello {"n":1}` || lines[0].LogLevel != "info" || lines[0].StreamName != "app" || lines[0].LoggedAt.IsZero() {
		t.Fatalf("%+v", lines)
	}
	quiet, qrec := watchtower15test.NewClient(t)
	_ = quiet
	qrec.AssertNothingPushed(t)
	rt := &recordT{T: t}
	rec.AssertNothingPushed(rt)
	if len(rt.errs) != 1 {
		t.Fatalf("AssertNothingPushed passed with %d points and %d lines pushed", len(points), len(lines))
	}
}

// T4: NewMetrics records increments and gauges for code typed against the application's own interface.
func TestT4Metrics(t *testing.T) {
	var m interface {
		Increment(string, int64)
		Gauge(string, float64)
	} = watchtower15test.NewMetrics()
	m.Increment("a", 2)
	m.Increment("a", 3)
	m.Gauge("g", 1)
	m.Gauge("g", 4.5)
	fm := m.(*watchtower15test.Metrics)
	if fm.Increments()["a"] != 5 || fm.Gauges()["g"] != 4.5 {
		t.Fatalf("%v %v", fm.Increments(), fm.Gauges())
	}
	fm.AssertIncremented(t, "a", 5)
	rt := &recordT{T: t}
	fm.AssertIncremented(rt, "a", 6)
	if len(rt.errs) != 1 {
		t.Fatalf("AssertIncremented did not fail: %v", rt.errs)
	}
	var _ interface {
		Increment(string, int64)
		Gauge(string, float64)
	} = (*watchtower15.Aggregator)(nil)
}

// T9: a fake clock: a retry wait is recorded, not slept; an aggregator and a handler on the client read it; WithClock given to a call is refused.
func TestT9FakeClock(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	clock := watchtower15test.NewFakeClock(t0)
	client, rec := watchtower15test.NewClient(t, watchtower15test.WithClock(clock))
	rec.QueueResponse("public.domains.view", 429, http.Header{"Retry-After": {"30"}}, watchtower15test.Problem(429, "rate_limited", "slow"))
	rec.Queue("public.domains.view", 200, watchtower15test.Envelope(map[string]any{"name": "example.com"}))
	start := time.Now()
	view, err := client.Domains.View(context.Background(), "d-1", nil)
	if err != nil || view.Name != "example.com" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v %v after %v", view, err, time.Since(start))
	}
	rec.AssertCalled(t, "public.domains.view", 2)
	if got := clock.Sleeps(); len(got) != 1 || got[0] != 30*time.Second || !clock.Now().Equal(t0.Add(30*time.Second)) {
		t.Fatalf("sleeps %v now %v", got, clock.Now())
	}
	// an aggregator and a handler on the client read its clock: a bucket closes after Advance
	bc := watchtower15test.NewFakeClock(t0)
	c3, rec3 := watchtower15test.NewClient(t, watchtower15test.WithClock(bc))
	agg := watchtower15.NewAggregator(c3, watchtower15.AggregatorOptions{ManualFlush: true})
	agg.Increment("a", 1)
	agg.Flush(context.Background())
	rec3.AssertNotCalled(t, "ingest.metrics.push")
	bc.Advance(70 * time.Second)
	if rep := agg.Flush(context.Background()); rep.BucketsSent != 1 {
		t.Fatalf("%+v", rep)
	}
	rec3.AssertCalled(t, "ingest.metrics.push", 1)
	if pts := rec3.PushedPoints(); len(pts) != 1 || !pts[0].RecordedAt.Equal(t0.Truncate(time.Minute)) {
		t.Fatalf("%+v", pts)
	}
	h := wt15slog.NewHandler(c3, &wt15slog.Options{ManualFlush: true})
	slog.New(h).Info("x")
	if rep := h.Flush(context.Background()); rep.LinesSent != 1 {
		t.Fatalf("%+v", rep)
	}
	if lines := rec3.PushedLines(); len(lines) != 1 || !lines[0].LoggedAt.IsZero() && lines[0].LoggedAt.Year() < 2026 {
		t.Fatalf("%+v", lines)
	}
	// a client option given to a call is refused
	_, err = client.Domains.View(context.Background(), "d-1", nil, watchtower15test.WithClock(clock))
	var ce *watchtower15.ConfigError
	if !errors.As(err, &ce) || ce.Option != "watchtower15test.WithClock" {
		t.Fatalf("%v", err)
	}
	// the clock itself
	fc := watchtower15test.NewFakeClock(t0)
	ctx, cancel := context.WithCancel(context.Background())
	if err := fc.Sleep(ctx, 30*time.Second); err != nil || !fc.Now().Equal(t0.Add(30*time.Second)) || len(fc.Sleeps()) != 1 {
		t.Fatalf("%v %v", err, fc.Now())
	}
	cancel()
	if err := fc.Sleep(ctx, time.Second); !errors.Is(err, context.Canceled) || len(fc.Sleeps()) != 1 {
		t.Fatalf("%v", err)
	}
	fc.Advance(time.Hour)
	if !fc.Now().Equal(t0.Add(30*time.Second+time.Hour)) || len(fc.Sleeps()) != 1 {
		t.Fatalf("%v", fc.Now())
	}
}
