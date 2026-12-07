package watchtower15

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

var ingestKey = regexp.MustCompile(`^wt15go-[0-9a-f]{64}$`)

func gunzip(t *testing.T, body string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatalf("a chunk is not gzip: %v", err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pointsAnswer answers a metric chunk as the server does: how many points it held, one batch id, every reason at 0.
func pointsAnswer(extraRejected map[string]int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var raw, _ = io.ReadAll(r.Body)
		zr, _ := gzip.NewReader(bytes.NewReader(raw))
		plain, _ := io.ReadAll(zr)
		var env struct {
			Points []json.RawMessage `json:"points"`
		}
		_ = json.Unmarshal(plain, &env)
		rejected := map[string]int{}
		for _, reason := range rejectionReasons {
			rejected[string(reason)] = 0
		}
		for k, v := range extraRejected {
			rejected[k] = v
		}
		data, _ := json.Marshal(map[string]any{"accepted": true, "points": len(env.Points), "batch_id": fmt.Sprintf("b-%d", len(raw)), "rejected": rejected})
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"success","status_code":200,"request_id":"r1","data":%s}`, data)
	}
}

func points(n int, at time.Time) []MetricPoint {
	out := make([]MetricPoint, n)
	for i := range out {
		out[i] = MetricPoint{Metric: fmt.Sprintf("app.m%d", i), MetricType: MetricTypeCount, Value: float64(i), RecordedAt: at}
	}
	return out
}

// I1: chunks under the caps, and the refusals before anything is sent.
func TestI1ChunksAndRefusals(t *testing.T) {
	srv, rec := script(t, pointsAnswer(map[string]int{"too_old": 1}))
	c, fc := testClient(t, srv.URL)
	got, err := c.Ingest.Metrics.Push(context.Background(), points(2500, fc.now))
	if err != nil || rec.count() != 3 || got.Chunks != 3 || got.Sent != 2500 || got.Count != 2500 || !got.Accepted || len(got.BatchIDs) != 3 || len(got.IdempotencyKeys) != 3 || len(got.Raw) != 3 {
		t.Fatalf("%+v %v after %d sends", got, err, rec.count())
	}
	if got.Rejected[RejectionReasonTooOld] != 3 || got.RejectedTotal() != 3 || got.Rejected[RejectionReasonOverMetricCap] != 0 {
		t.Fatalf("rejected %v", got.Rejected)
	}
	var sizes []int
	for _, r := range rec.reqs {
		var env struct {
			Points []json.RawMessage `json:"points"`
		}
		plain := gunzip(t, r.body)
		if len(plain) > 1_000_000 {
			t.Fatalf("a chunk of %d bytes", len(plain))
		}
		if err := json.Unmarshal(plain, &env); err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, len(env.Points))
	}
	if fmt.Sprint(sizes) != "[1000 1000 500]" {
		t.Fatalf("chunk sizes %v", sizes)
	}
	// the byte cap cuts a chunk before the item cap does
	srv, rec = script(t, pointsAnswer(nil))
	c, fc = testClient(t, srv.URL)
	big := make([]MetricPoint, 30)
	for i := range big {
		big[i] = MetricPoint{Metric: strings.Repeat("k", 100_000) + fmt.Sprint(i), MetricType: MetricTypeLevel, Value: 1, RecordedAt: fc.now}
	}
	if got, err := c.Ingest.Metrics.Push(context.Background(), big); err != nil || got.Chunks < 3 || got.Sent != 30 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, r := range rec.reqs {
		if n := len(gunzip(t, r.body)); n > 1_000_000 {
			t.Fatalf("a chunk of %d bytes", n)
		}
	}
	// the refusals: one item over the cap alone, no type, NaN: each names its index and nothing is sent
	srv, rec = script(t, pointsAnswer(nil))
	c, fc = testClient(t, srv.URL)
	cases := []struct {
		name string
		pts  []MetricPoint
		idx  int
	}{
		{"over the cap", []MetricPoint{{Metric: "a", MetricType: MetricTypeCount}, {Metric: strings.Repeat("x", 1_000_001), MetricType: MetricTypeCount}}, 1},
		{"no type", []MetricPoint{{Metric: "a", MetricType: MetricTypeCount}, {Metric: "b"}}, 1},
		{"a type that is no type", []MetricPoint{{Metric: "b", MetricType: "gauge"}}, 0},
		{"NaN", []MetricPoint{{Metric: "a", MetricType: MetricTypeCount, Value: nan()}}, 0},
	}
	for _, tc := range cases {
		_, err := c.Ingest.Metrics.Push(context.Background(), tc.pts)
		var ip *InvalidPayloadError
		if !errors.As(err, &ip) || ip.Index != tc.idx || !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// a point named by uuid needs no type
	if _, err := c.Ingest.Metrics.Push(context.Background(), []MetricPoint{{MetricUUID: "0b0a5fd0-0000-4000-8000-000000000000", Value: 1, RecordedAt: fc.now}}); err != nil {
		t.Fatal(err)
	}
	if rec.count() != 1 {
		t.Fatalf("%d requests: a refused push sent something", rec.count())
	}
}

func nan() float64 {
	var zero float64
	return zero / zero
}

// I2: the keys.
func TestI2Keys(t *testing.T) {
	srv, rec := script(t, pointsAnswer(nil))
	c, fc := testClient(t, srv.URL)
	recent := points(3, fc.now)
	a, err := c.Ingest.Metrics.Push(context.Background(), recent)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Ingest.Metrics.Push(context.Background(), recent)
	if err != nil {
		t.Fatal(err)
	}
	if a.IdempotencyKeys[0] == b.IdempotencyKeys[0] || !ingestKey.MatchString(a.IdempotencyKeys[0]) || !ingestKey.MatchString(b.IdempotencyKeys[0]) {
		t.Fatalf("recent points: %v %v", a.IdempotencyKeys, b.IdempotencyKeys)
	}
	old := points(3, fc.now.Add(-45*24*time.Hour))
	x, _ := c.Ingest.Metrics.Push(context.Background(), old)
	y, _ := c.Ingest.Metrics.Push(context.Background(), old)
	if x.IdempotencyKeys[0] != y.IdempotencyKeys[0] || !ingestKey.MatchString(x.IdempotencyKeys[0]) {
		t.Fatalf("a backfill chunk twice: %v %v", x.IdempotencyKeys, y.IdempotencyKeys)
	}
	if rec.reqs[2].header.Get("Idempotency-Key") != x.IdempotencyKeys[0] {
		t.Fatal("the header is not the key reported")
	}
	// a caller key: as given for one chunk, <key>/<i> for several
	one, err := c.Ingest.Metrics.Push(context.Background(), recent, option.WithIdempotencyKey("batch-7"))
	if err != nil || one.IdempotencyKeys[0] != "batch-7" {
		t.Fatalf("%v %v", one, err)
	}
	three, err := c.Ingest.Metrics.Push(context.Background(), points(2500, fc.now), option.WithIdempotencyKey("batch-8"))
	if err != nil || fmt.Sprint(three.IdempotencyKeys) != "[batch-8/0 batch-8/1 batch-8/2]" {
		t.Fatalf("%v %v", three, err)
	}
	// a key that is 101 characters, or holds a space, is refused naming the key, and nothing is sent
	before := rec.count()
	for _, key := range []string{strings.Repeat("k", 101), "has space"} {
		_, err := c.Ingest.Metrics.Push(context.Background(), recent, option.WithIdempotencyKey(key))
		var ip *InvalidPayloadError
		if !errors.As(err, &ip) || ip.Index != -1 || !strings.Contains(err.Error(), "idempotency key") {
			t.Errorf("%q: %v", key, err)
		}
	}
	if rec.count() != before {
		t.Fatal("a refused key sent a request")
	}
	if _, err := c.Ingest.Metrics.Push(context.Background(), recent, option.WithIdempotencyKey(strings.Repeat("k", 100))); err != nil {
		t.Fatalf("a key of 100 characters: %v", err)
	}
}

// I3: a chunk's body is gzip with no Content-Encoding, JSON in input order.
func TestI3Body(t *testing.T) {
	srv, rec := script(t, pointsAnswer(nil))
	c, fc := testClient(t, srv.URL)
	at := fc.now.Add(-time.Hour).Truncate(time.Millisecond).Add(123 * time.Millisecond)
	if _, err := c.Ingest.Metrics.Push(context.Background(), []MetricPoint{
		{Metric: "b.metric", MetricType: MetricTypeLevel, Value: 2.5, RecordedAt: at}, {MetricUUID: "u-1", Value: 1}, {Metric: "a<b>&c", MetricType: MetricTypeCount, Value: 3},
	}); err != nil {
		t.Fatal(err)
	}
	r := rec.reqs[0]
	if r.header.Get("Content-Encoding") != "" || r.header.Get("Content-Type") != "application/json" || r.header.Get("Authorization") != "Bearer "+testMetricsToken {
		t.Fatalf("headers %v", r.header)
	}
	plain := string(gunzip(t, r.body))
	want := fmt.Sprintf(`{"points":[{"metric":"b.metric","metric_type":"level","recorded_at":%d,"value":2.5},{"metric_uuid":"u-1","value":1},{"metric":"a<b>&c","metric_type":"count","value":3}]}`, at.UnixMilli())
	if plain != want {
		t.Fatalf("body\n%s\nwant\n%s", plain, want)
	}
	// the same chunk is the same bytes
	if _, err := c.Ingest.Metrics.Push(context.Background(), []MetricPoint{{Metric: "b.metric", MetricType: MetricTypeLevel, Value: 2.5, RecordedAt: at}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ingest.Metrics.Push(context.Background(), []MetricPoint{{Metric: "b.metric", MetricType: MetricTypeLevel, Value: 2.5, RecordedAt: at}}); err != nil {
		t.Fatal(err)
	}
	if rec.reqs[1].body != rec.reqs[2].body {
		t.Fatal("a rebuilt chunk is not byte for byte the same")
	}
}

// I4: chunk 2 of 3 fails with 422: the error carries what chunk 1 got through and chunk 3 is never sent.
func TestI4Partial(t *testing.T) {
	srv, rec := script(t, pointsAnswer(nil), status(422, `{"status":"failure","message":"nope","data":{"code":"invalid"}}`), pointsAnswer(nil))
	c, fc := testClient(t, srv.URL)
	_, err := c.Ingest.Metrics.Push(context.Background(), points(2500, fc.now))
	var e *Error
	if !errors.As(err, &e) || !errors.Is(err, ErrInvalidRequest) || e.Partial == nil || e.Partial.Chunks != 1 || e.Partial.Sent != 1000 || e.Partial.Count != 1000 || len(e.Partial.IdempotencyKeys) != 1 || rec.count() != 2 {
		t.Fatalf("%v partial %+v after %d sends", err, e, rec.count())
	}
	// a first chunk that fails has no partial result
	srv, _ = script(t, status(422, `{"status":"failure","message":"nope","data":{"code":"invalid"}}`))
	c, fc = testClient(t, srv.URL)
	_, err = c.Ingest.Metrics.Push(context.Background(), points(10, fc.now))
	if !errors.As(err, &e) || e.Partial != nil {
		t.Fatalf("%v %+v", err, e)
	}
}

// I5: an empty push sends nothing and needs no token.
func TestI5EmptyPush(t *testing.T) {
	srv, rec := script(t, pointsAnswer(nil))
	c, _ := testClient(t, srv.URL)
	for _, push := range []func() (*IngestResult, error){
		func() (*IngestResult, error) { return c.Ingest.Metrics.Push(context.Background(), nil) },
		func() (*IngestResult, error) { return c.Ingest.Metrics.Push(context.Background(), []MetricPoint{}) },
	} {
		got, err := push()
		if err != nil || got.Kind != "metrics" || got.Accepted || got.Count != 0 || got.Sent != 0 || got.Chunks != 0 || len(got.Rejected) != len(rejectionReasons) || got.RejectedTotal() != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	}
	bare := mustClient(t)
	if got, err := bare.Ingest.Metrics.Push(context.Background(), nil); err != nil || got.Kind != "metrics" {
		t.Fatalf("an empty push with no token: %v %v", got, err)
	}
	if _, err := bare.Ingest.Metrics.Push(context.Background(), points(1, time.Now())); err == nil || !strings.Contains(err.Error(), "WT15_METRICS_TOKEN") {
		t.Fatalf("a push with no token: %v", err)
	}
	if rec.count() != 0 {
		t.Fatalf("%d requests", rec.count())
	}
}

// I6: List.
func TestI6List(t *testing.T) {
	srv, rec := script(t, status(200, `{"status":"success","data":{"metrics":[{"uuid":"u-1","key":"app.hits","type":"count","status":"active"},{"uuid":"u-2","key":"app.queue","type":"level","status":"awaiting_approval"}],"limits":{"max_metrics":50,"used":2}}}`))
	c, _ := testClient(t, srv.URL)
	got, err := c.Ingest.Metrics.List(context.Background())
	if err != nil || len(got.Metrics) != 2 || got.Metrics[1].Status != "awaiting_approval" || got.Metrics[0].Key != "app.hits" || got.Limits.MaxMetrics != 50 || got.Limits.Used != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if rec.reqs[0].method != "GET" || rec.reqs[0].header.Get("Authorization") != "Bearer "+testMetricsToken || !strings.Contains(string(got.RawJSON()), "awaiting_approval") {
		t.Fatalf("%+v", rec.reqs[0])
	}
	if _, err := c.Ingest.Metrics.List(context.Background(), option.WithIdempotencyKey("k")); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("%v", err)
	}
}
