package watchtower15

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
	"testing/synctest"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

// stubIngest is an in-memory ingest endpoint: a RoundTripper that records every push and answers as scripted, so a test never touches the network (and may run in a
// synctest bubble).
type stubIngest struct {
	mu      sync.Mutex
	pushes  []stubPush
	behave  func(n int, r *http.Request) (*http.Response, error)
	each    func()
	headers []http.Header
}

type stubPush struct {
	key    string
	points []map[string]any
	token  string
}

func (s *stubIngest) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	var env struct {
		Points []map[string]any `json:"points"`
	}
	if err == nil {
		plain, _ := io.ReadAll(zr)
		_ = json.Unmarshal(plain, &env)
	}
	s.mu.Lock()
	s.pushes = append(s.pushes, stubPush{key: r.Header.Get("Idempotency-Key"), points: env.Points, token: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")})
	n := len(s.pushes)
	s.headers = append(s.headers, r.Header.Clone())
	each := s.each
	behave := s.behave
	s.mu.Unlock()
	if each != nil {
		each()
	}
	if behave != nil {
		if resp, err := behave(n, r); resp != nil || err != nil {
			return resp, err
		}
	}
	rejected := map[string]int{}
	for _, reason := range rejectionReasons {
		rejected[string(reason)] = 0
	}
	body, _ := json.Marshal(map[string]any{"status": "success", "data": map[string]any{"accepted": true, "points": len(env.Points), "batch_id": fmt.Sprintf("b%d", n), "rejected": rejected}})
	return jsonResponse(r, 200, string(body)), nil
}

func jsonResponse(r *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func (s *stubIngest) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pushes)
}

func (s *stubIngest) all() []stubPush {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubPush(nil), s.pushes...)
}

// aggClient is a client for aggregator tests: the stub transport, a metric token, and the given clock and extra options.
func aggClient(t *testing.T, stub *stubIngest, clock any, extra ...option.RequestOption) *Client {
	t.Helper()
	opts := []option.RequestOption{option.WithAPIKey(testKey()), option.WithMetricsToken(testMetricsToken), option.WithIngestURL("https://ingest.example.test"),
		option.WithHTTPClient(&http.Client{Transport: stub})}
	if c, ok := clock.(interface {
		Now() time.Time
		Sleep(context.Context, time.Duration) error
	}); ok {
		opts = append(opts, withClock(c))
	}
	return mustClient(t, append(opts, extra...)...)
}

func pointOf(t *testing.T, p stubPush, key string) map[string]any {
	t.Helper()
	for _, pt := range p.points {
		if pt["metric"] == key {
			return pt
		}
	}
	t.Fatalf("no point %q in %+v", key, p.points)
	return nil
}

var minute0 = time.Unix(1_800_000_000-1_800_000_000%60, 0) // a minute's first second

// M1: concurrent increments sum; the last gauge wins.
func TestM1ConcurrentIncrements(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true})
	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				a.Increment("app.hits", 1)
			}
		}()
	}
	wg.Wait()
	a.Gauge("app.queue", 3)
	a.Gauge("app.queue", 7.5)
	fc.now = minute0.Add(70 * time.Second)
	rep := a.Flush(context.Background())
	if rep.Status != "flushed" || rep.BucketsSent != 1 || stub.count() != 1 {
		t.Fatalf("%+v after %d pushes", rep, stub.count())
	}
	p := stub.all()[0]
	if v := pointOf(t, p, "app.hits")["value"]; v != float64(64000) {
		t.Fatalf("hits %v", v)
	}
	if v := pointOf(t, p, "app.queue")["value"]; v != 7.5 {
		t.Fatalf("queue %v", v)
	}
}

// M2: a bucket closes at second 5 of the next minute and is sent once, with its start as recorded_at and its type.
func TestM2BucketClosesAtSecondFive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := &stubIngest{}
		a := NewAggregator(aggClient(t, stub, nil), AggregatorOptions{})
		start := time.Now()
		a.Increment("app.hits", 3)
		time.Sleep(64 * time.Second)
		synctest.Wait()
		if stub.count() != 0 {
			t.Fatalf("sent at second 64: %d pushes", stub.count())
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if stub.count() != 1 {
			t.Fatalf("%d pushes after the bucket closed", stub.count())
		}
		pt := pointOf(t, stub.all()[0], "app.hits")
		bucketStart := start.Truncate(time.Minute).UnixMilli()
		if pt["recorded_at"] != float64(bucketStart) || pt["metric_type"] != "count" || pt["value"] != float64(3) {
			t.Fatalf("%+v want recorded_at %d", pt, bucketStart)
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if stub.count() != 1 {
			t.Fatalf("an empty minute was sent: %d pushes", stub.count())
		}
		a.Close(context.Background())
	})
}

// M5: the allow-list.
func TestM5AllowList(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true, AllowList: map[string]MetricType{"app.hits": MetricTypeCount, "app.queue": MetricTypeLevel, "bad key": MetricTypeCount, "app.odd": "gauge"}})
	problems := a.ConfigProblems()
	if len(problems) != 2 || !strings.Contains(problems[0], "`app.odd`") || !strings.Contains(problems[0], "not count or level") || !strings.Contains(problems[1], "`bad key`") || !strings.Contains(problems[1], "invalid key") {
		t.Fatalf("problems %v", problems)
	}
	a.Increment("app.other", 1) // unlisted
	a.Increment("app.queue", 1) // a level key counted
	a.Gauge("app.hits", 2)      // a count key gauged
	a.Increment("app.hits", 5)
	a.Gauge("app.queue", 9)
	fc.now = minute0.Add(70 * time.Second)
	rep := a.Flush(context.Background())
	if rep.Errors["not_allowed"] != 3 || len(rep.ConfigProblems) != 2 || stub.count() != 1 {
		t.Fatalf("%+v", rep)
	}
	p := stub.all()[0]
	if len(p.points) != 2 || pointOf(t, p, "app.hits")["metric_type"] != "count" || pointOf(t, p, "app.queue")["metric_type"] != "level" {
		t.Fatalf("%+v", p.points)
	}
}

// M6: invalid key, negative count, NaN gauge; no panic.
func TestM6Validation(t *testing.T) {
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, &stubIngest{}, fc), AggregatorOptions{ManualFlush: true})
	for _, k := range []string{"", ".starts.with.dot", "has space", strings.Repeat("k", 101), "ünï"} {
		a.Increment(k, 1)
		a.Gauge(k, 1)
	}
	a.Increment("ok", -1)
	a.Increment("ok", 0)
	a.Gauge("ok", nan())
	a.Gauge("ok", -nan())
	rep := a.Flush(context.Background())
	if rep.Errors["invalid_key"] != 10 || rep.Errors["negative_count"] != 1 || rep.Errors["invalid_value"] != 2 || rep.Requests != 0 {
		t.Fatalf("%+v", rep)
	}
	if again := a.Flush(context.Background()); len(again.Errors) != 0 {
		t.Fatalf("the counters were not reset: %v", again.Errors)
	}
}

// M7: a heartbeat with nothing counted is sent every run.
func TestM7Heartbeat(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true, Heartbeat: "app.heartbeat"})
	if r := a.Flush(context.Background()); !r.HeartbeatAdded || r.Requests != 0 {
		t.Fatalf("%+v", r)
	}
	for i := 1; i <= 3; i++ {
		fc.now = fc.now.Add(time.Minute)
		r := a.Flush(context.Background())
		if !r.HeartbeatAdded || r.Requests != 1 || stub.count() != i {
			t.Fatalf("run %d: %+v after %d pushes", i, r, stub.count())
		}
		if v := pointOf(t, stub.all()[i-1], "app.heartbeat")["value"]; v != float64(1) {
			t.Fatalf("heartbeat %v", v)
		}
	}
	bad := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true, Heartbeat: "bad key"})
	if p := bad.ConfigProblems(); len(p) != 1 || !strings.Contains(p[0], "heartbeat") {
		t.Fatalf("%v", p)
	}
	// the heartbeat key passes the allow-list as a count even when unlisted
	listed := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true, Heartbeat: "hb", AllowList: map[string]MetricType{"a": MetricTypeCount}})
	listed.Increment("hb", 1)
	if r := listed.Flush(context.Background()); r.Errors["not_allowed"] != 0 {
		t.Fatalf("%+v", r)
	}
}

// M10: a disabled aggregator sends nothing and says so.
func TestM10Disabled(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{Disabled: true, Heartbeat: "hb"})
	a.Increment("a", 1)
	a.Gauge("a", 1)
	fc.now = fc.now.Add(5 * time.Minute)
	for _, r := range []FlushReport{a.Flush(context.Background()), a.FlushFinal(context.Background()), a.Close(context.Background())} {
		if r.Status != "disabled" || r.Requests != 0 {
			t.Fatalf("%+v", r)
		}
	}
	if stub.count() != 0 {
		t.Fatal("a disabled aggregator sent")
	}
}

// M14: a key both incremented and gauged in one bucket sends its count and counts type_conflict.
func TestM14TypeConflict(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true})
	a.Increment("app.both", 4)
	a.Gauge("app.both", 9)
	fc.now = fc.now.Add(time.Minute)
	rep := a.Flush(context.Background())
	if rep.Errors["type_conflict"] != 1 || stub.count() != 1 {
		t.Fatalf("%+v", rep)
	}
	pt := pointOf(t, stub.all()[0], "app.both")
	if pt["value"] != float64(4) || pt["metric_type"] != "count" || len(stub.all()[0].points) != 1 {
		t.Fatalf("%+v", stub.all()[0].points)
	}
}

// M15: under ManualFlush no goroutine is started and nothing is sent while time passes; Flush sends the closed buckets, FlushFinal the open one too.
func TestM15ManualFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := &stubIngest{}
		a := NewAggregator(aggClient(t, stub, nil), AggregatorOptions{ManualFlush: true})
		if a.stop != nil || a.done != nil {
			t.Fatal("a goroutine was prepared")
		}
		a.Increment("app.hits", 1)
		time.Sleep(61 * time.Second)
		a.Increment("app.hits", 2)
		time.Sleep(65 * time.Second)
		a.Increment("app.hits", 4)
		synctest.Wait()
		if stub.count() != 0 {
			t.Fatalf("%d pushes while time passed", stub.count())
		}
		rep := a.Flush(context.Background())
		if rep.BucketsSent != 2 || stub.count() != 2 {
			t.Fatalf("%+v after %d pushes", rep, stub.count())
		}
		rep = a.FlushFinal(context.Background())
		if rep.BucketsSent != 1 || stub.count() != 3 || pointOf(t, stub.all()[2], "app.hits")["value"] != float64(4) {
			t.Fatalf("%+v after %d pushes", rep, stub.count())
		}
	})
}

// M16: zero options take the defaults; a value outside its bounds is clamped.
func TestM16Options(t *testing.T) {
	c := aggClient(t, &stubIngest{}, nil)
	cases := []struct {
		o                 AggregatorOptions
		buckets, requests int
		timeout           time.Duration
	}{
		{AggregatorOptions{ManualFlush: true}, 60, 10, 3 * time.Second},
		{AggregatorOptions{ManualFlush: true, MaxBuckets: 1}, 2, 10, 3 * time.Second},
		{AggregatorOptions{ManualFlush: true, MaxBuckets: 5000}, 1440, 10, 3 * time.Second},
		{AggregatorOptions{ManualFlush: true, MaxRequests: -1}, 60, 1, 3 * time.Second},
		{AggregatorOptions{ManualFlush: true, MaxRequests: 100}, 60, 60, 3 * time.Second},
		{AggregatorOptions{ManualFlush: true, Timeout: 100 * time.Millisecond}, 60, 10, 500 * time.Millisecond},
		{AggregatorOptions{ManualFlush: true, Timeout: time.Minute}, 60, 10, 10 * time.Second},
		{AggregatorOptions{ManualFlush: true, MaxBuckets: -3}, 2, 10, 3 * time.Second},
	}
	for _, tc := range cases {
		a := NewAggregator(c, tc.o)
		if a.maxBuckets != tc.buckets || a.maxRequests != tc.requests || a.timeout != tc.timeout {
			t.Errorf("%+v: %d %d %v", tc.o, a.maxBuckets, a.maxRequests, a.timeout)
		}
	}
}
