package watchtower15

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

var aggKey = regexp.MustCompile(`^wt15agg-[!-~]{1,247}$`)

func respond(code int, body string) func(int, *http.Request) (*http.Response, error) {
	return func(_ int, r *http.Request) (*http.Response, error) { return jsonResponse(r, code, body), nil }
}

func problemJSON(code int, c string) string {
	return `{"status":"failure","message":"x","data":{"code":"` + c + `"}}`
}

// M3: a bucket sent again after a lost answer has the same key; two aggregators with identical counts have different keys.
func TestM3Keys(t *testing.T) {
	stub := &stubIngest{behave: func(n int, r *http.Request) (*http.Response, error) {
		if n == 1 {
			return nil, errors.New("connection reset")
		}
		return nil, nil
	}}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc, option.WithMaxRetries(0)), AggregatorOptions{ManualFlush: true})
	a.Increment("app.hits", 3)
	fc.now = fc.now.Add(time.Minute)
	first := a.Flush(context.Background())
	if first.StopReason != "transport" || first.BucketsSent != 0 {
		t.Fatalf("%+v", first)
	}
	second := a.Flush(context.Background())
	if second.BucketsSent != 1 || stub.count() != 2 {
		t.Fatalf("%+v after %d pushes", second, stub.count())
	}
	k := stub.all()
	if k[0].key != k[1].key || !aggKey.MatchString(k[0].key) {
		t.Fatalf("keys %q %q", k[0].key, k[1].key)
	}
	stub2 := &stubIngest{}
	b1 := NewAggregator(aggClient(t, stub2, fc), AggregatorOptions{ManualFlush: true})
	b2 := NewAggregator(aggClient(t, stub2, fc), AggregatorOptions{ManualFlush: true})
	fc.now = minute0.Add(10 * time.Second)
	for _, b := range []*Aggregator{b1, b2} {
		b.Increment("app.hits", 3)
	}
	fc.now = fc.now.Add(time.Minute)
	b1.Flush(context.Background())
	b2.Flush(context.Background())
	pk := stub2.all()
	if len(pk) != 2 || pk[0].key == pk[1].key {
		t.Fatalf("two aggregators with identical counts: %v", pk)
	}
}

// M4: D13's status table, one case per outcome.
func TestM4StatusTable(t *testing.T) {
	cases := []struct {
		name     string
		behave   func(int, *http.Request) (*http.Response, error)
		stop     string
		counter  string
		kept     bool
		dropped  int
		noToken  bool
		sentTwo  bool
		panicked bool
	}{
		{name: "2xx", behave: nil, stop: ""},
		{name: "401", behave: respond(401, problemJSON(401, "unauthorised")), stop: "auth", counter: "auth", kept: true},
		{name: "403 on ingest", behave: respond(403, problemJSON(403, "forbidden")), stop: "auth", counter: "auth", kept: true},
		{name: "no token", noToken: true, stop: "config", counter: "config", kept: true},
		{name: "3xx", behave: func(_ int, r *http.Request) (*http.Response, error) {
			resp := jsonResponse(r, 302, "")
			resp.Header.Set("Location", "https://elsewhere.example/x")
			return resp, nil
		}, stop: "redirect", counter: "redirect", kept: true},
		{name: "transport error", behave: func(int, *http.Request) (*http.Response, error) { return nil, errors.New("dial: refused") }, stop: "transport", counter: "transport", kept: true},
		{name: "429", behave: respond(429, problemJSON(429, "throttled")), stop: "transport", counter: "transport", kept: true},
		{name: "500", behave: respond(500, problemJSON(500, "boom")), stop: "transport", counter: "transport", kept: true},
		{name: "503", behave: respond(503, problemJSON(503, "down")), stop: "transport", counter: "transport", kept: true},
		{name: "408", behave: respond(408, problemJSON(408, "timeout")), stop: "transport", counter: "transport", kept: true},
		{name: "an edge page", behave: respond(200, "<html>nope</html>"), stop: "transport", counter: "transport", kept: true},
		{name: "422", behave: respond(422, problemJSON(422, "invalid")), stop: "", counter: "dropped_rejected", dropped: 1},
		{name: "404", behave: respond(404, problemJSON(404, "not_found")), stop: "", counter: "dropped_rejected", dropped: 1},
		{name: "a panic", behave: func(int, *http.Request) (*http.Response, error) { panic("boom") }, stop: "internal", counter: "internal", kept: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubIngest{behave: tc.behave}
			fc := &stepClock{now: minute0.Add(10 * time.Second)}
			opts := []option.RequestOption{option.WithMaxRetries(0)}
			var c *Client
			if tc.noToken {
				c = mustClient(t, option.WithAPIKey(testKey()), option.WithIngestURL("https://ingest.example.test"), option.WithHTTPClient(&http.Client{Transport: stub}), withClock(fc))
			} else {
				c = aggClient(t, stub, fc, opts...)
			}
			a := NewAggregator(c, AggregatorOptions{ManualFlush: true})
			a.Increment("a.one", 1)
			fc.now = fc.now.Add(time.Minute)
			// a second bucket, so a drop is seen to go on and a stop to keep it
			rep := a.Flush(context.Background())
			if rep.StopReason != tc.stop || rep.ChunksDropped != tc.dropped {
				t.Fatalf("%+v", rep)
			}
			if tc.counter != "" && rep.Errors[tc.counter] != 1 {
				t.Fatalf("counter %s: %v", tc.counter, rep.Errors)
			}
			if tc.kept {
				if rep.BucketsSent != 0 || !a.hasData(minute0.Unix()/60) {
					t.Fatalf("a failed run did not keep its bucket: %+v", rep)
				}
			} else if a.hasData(minute0.Unix() / 60) {
				t.Fatalf("the bucket was kept: %+v", rep)
			}
			if tc.stop == "" && tc.dropped == 0 && rep.BucketsSent != 1 {
				t.Fatalf("%+v", rep)
			}
		})
	}
	// an encoding failure or an invalid payload drops the chunk; the run goes on
	a := NewAggregator(aggClient(t, &stubIngest{}, &stepClock{now: minute0}), AggregatorOptions{ManualFlush: true})
	run := &flushRun{rejected: map[string]int64{}}
	if got := a.outcome(run, &InvalidPayloadError{Index: 0, Reason: "x"}); got != "dropped" || run.chunksDropped != 1 {
		t.Fatalf("%q", got)
	}
	// the rejected reasons of an accepted chunk are summed into the report
	stub := &stubIngest{behave: respond(200, `{"status":"success","data":{"accepted":true,"points":1,"batch_id":"b","rejected":{"too_old":2,"over_point_rate":0}}}`)}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	b := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true})
	b.Increment("a", 1)
	fc.now = fc.now.Add(time.Minute)
	if rep := b.Flush(context.Background()); rep.Rejected["too_old"] != 2 || len(rep.Rejected) != 1 || rep.Points != 1 {
		t.Fatalf("%+v", rep)
	}
}

// M8: 61 minutes without a run: the oldest buckets are dropped, the window goes oldest first within the request and time budgets.
func TestM8WindowAndBudgets(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true})
	for i := 0; i < 62; i++ {
		a.Increment("app.hits", 1)
		fc.now = fc.now.Add(time.Minute)
	}
	// the clock is now 62 minutes after the first count: buckets 0 and 1 are below the window of 60
	rep := a.Flush(context.Background())
	if rep.BucketsDropped < 1 || rep.Errors["dropped_age"] != int64(rep.BucketsDropped) || rep.Requests != 10 || rep.StopReason != "max_requests" || rep.BucketsSent != 10 {
		t.Fatalf("%+v", rep)
	}
	var last float64
	for _, p := range stub.all() {
		at, _ := pointOf(t, p, "app.hits")["recorded_at"].(float64)
		if at <= last {
			t.Fatalf("not oldest first: %v after %v", at, last)
		}
		last = at
	}
	// the next run goes on from where the last stopped
	rep = a.Flush(context.Background())
	if rep.BucketsSent != 10 || stub.count() != 20 {
		t.Fatalf("%+v after %d pushes", rep, stub.count())
	}
	// the 90 s deadline: each request takes 20 s of the client's time, so no request starts after the fifth
	slow := &stubIngest{}
	sc := &stepClock{now: minute0.Add(10 * time.Second)}
	slow.each = func() { sc.now = sc.now.Add(20 * time.Second) }
	b := NewAggregator(aggClient(t, slow, sc), AggregatorOptions{ManualFlush: true, MaxRequests: 60})
	for i := 0; i < 12; i++ {
		b.Increment("app.hits", 1)
		sc.now = sc.now.Add(time.Minute)
	}
	slow.mu.Lock()
	slow.pushes = nil
	slow.mu.Unlock()
	rep = b.Flush(context.Background())
	if rep.StopReason != "max_requests" || rep.Requests != 5 {
		t.Fatalf("%+v", rep)
	}
}

// M9: Close sends the open bucket; later increments, a second Close and a nil aggregator do nothing.
func TestM9Close(t *testing.T) {
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	a := NewAggregator(aggClient(t, stub, fc), AggregatorOptions{ManualFlush: true})
	a.Increment("app.hits", 2)
	rep := a.Close(context.Background())
	if rep.Status != "flushed" || rep.BucketsSent != 1 || stub.count() != 1 {
		t.Fatalf("%+v", rep)
	}
	a.Increment("app.hits", 5)
	a.Gauge("app.q", 1)
	if again := a.Close(context.Background()); again.Requests != 0 || stub.count() != 1 {
		t.Fatalf("%+v", again)
	}
	var nilAgg *Aggregator
	nilAgg.Increment("a", 1)
	nilAgg.Gauge("a", 1)
	if nilAgg.Flush(context.Background()).Requests != 0 || nilAgg.FlushFinal(context.Background()).Requests != 0 || nilAgg.Close(context.Background()).Requests != 0 || nilAgg.ConfigProblems() != nil {
		t.Fatal("a nil aggregator did something")
	}
	// Close ends the loop of a running aggregator
	synctest.Test(t, func(t *testing.T) {
		r := &stubIngest{}
		b := NewAggregator(aggClient(t, r, nil), AggregatorOptions{})
		b.Increment("app.hits", 1)
		b.Close(context.Background())
		if r.count() != 1 {
			t.Fatalf("%d pushes", r.count())
		}
	})
}

// M11: one Warn record per run with something to report, none for a clean run.
func TestM11WarnOncePerRun(t *testing.T) {
	var logs bytes.Buffer
	stub := &stubIngest{}
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	c := aggClient(t, stub, fc, option.WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))))
	a := NewAggregator(c, AggregatorOptions{ManualFlush: true})
	a.Increment("clean", 1)
	fc.now = fc.now.Add(time.Minute)
	a.Flush(context.Background())
	if logs.Len() != 0 {
		t.Fatalf("a clean run logged: %s", logs.String())
	}
	a.Increment("bad key", 1)
	a.Increment("also bad", 1)
	a.Flush(context.Background())
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"level":"WARN"`) || !strings.Contains(lines[0], `"wt15_sdk":true`) || !strings.Contains(lines[0], `"invalid_key":2`) {
		t.Fatalf("log: %q", logs.String())
	}
	if strings.Contains(logs.String(), testMetricsToken) {
		t.Fatal("a token in the log")
	}
}

// M12: FlushFinal with an open bucket sends it under |o0, then |o1 for new counts, and the loop keeps running.
func TestM12FlushFinalOpenBucket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := &stubIngest{}
		a := NewAggregator(aggClient(t, stub, nil), AggregatorOptions{})
		a.Increment("app.hits", 1)
		time.Sleep(10 * time.Second)
		r1 := a.FlushFinal(context.Background())
		a.Increment("app.hits", 1)
		r2 := a.FlushFinal(context.Background())
		if r1.BucketsSent != 1 || r2.BucketsSent != 1 || stub.count() != 2 {
			t.Fatalf("%+v %+v after %d pushes", r1, r2, stub.count())
		}
		pk := stub.all()
		if pk[0].key == pk[1].key || !aggKey.MatchString(pk[0].key) || !aggKey.MatchString(pk[1].key) {
			t.Fatalf("keys %q %q", pk[0].key, pk[1].key)
		}
		if a.openSent[time.Now().Unix()/60] != 2 {
			t.Fatalf("open sends %v", a.openSent)
		}
		// the loop is still running: the bucket the final flush left (one more count) is sent at second 5 of the next minute
		a.Increment("app.hits", 1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if stub.count() != 3 {
			t.Fatalf("%d pushes: the loop stopped", stub.count())
		}
		a.Close(context.Background())
	})
}

// M13: a token function that errors, returns "" or a token that is then refused.
func TestM13TokenFunction(t *testing.T) {
	fc := &stepClock{now: minute0.Add(10 * time.Second)}
	for _, tc := range []struct {
		name string
		f    func(context.Context) (string, error)
	}{
		{"error", func(context.Context) (string, error) { return "", errors.New("vault down") }},
		{"empty", func(context.Context) (string, error) { return "", nil }},
	} {
		stub := &stubIngest{}
		c := mustClient(t, option.WithMetricsTokenFunc(tc.f), option.WithIngestURL("https://ingest.example.test"), option.WithHTTPClient(&http.Client{Transport: stub}), withClock(fc))
		a := NewAggregator(c, AggregatorOptions{ManualFlush: true})
		a.Increment("a", 1)
		fc.now = minute0.Add(70 * time.Second)
		rep := a.Flush(context.Background())
		if rep.StopReason != "config" || rep.Errors["config"] != 1 || stub.count() != 0 || !a.hasData(minute0.Unix()/60) {
			t.Fatalf("%s: %+v", tc.name, rep)
		}
		fc.now = minute0.Add(10 * time.Second)
	}
	calls := 0
	stub := &stubIngest{behave: func(n int, r *http.Request) (*http.Response, error) {
		if n == 1 {
			return jsonResponse(r, 401, problemJSON(401, "unauthorised")), nil
		}
		return nil, nil
	}}
	c := mustClient(t, option.WithMetricsTokenFunc(func(context.Context) (string, error) { calls++; return testMetricsToken, nil }), option.WithIngestURL("https://ingest.example.test"),
		option.WithHTTPClient(&http.Client{Transport: stub}), withClock(fc))
	a := NewAggregator(c, AggregatorOptions{ManualFlush: true})
	a.Increment("a", 1)
	fc.now = minute0.Add(70 * time.Second)
	rep := a.Flush(context.Background())
	if rep.StopReason != "auth" || calls != 1 || c.core.secrets.memo != "" {
		t.Fatalf("%+v calls %d memo %q", rep, calls, c.core.secrets.memo)
	}
	rep = a.Flush(context.Background())
	if rep.BucketsSent != 1 || calls != 2 {
		t.Fatalf("%+v calls %d", rep, calls)
	}
}
