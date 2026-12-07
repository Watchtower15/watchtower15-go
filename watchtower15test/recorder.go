package watchtower15test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
)

// Call is one request the client sent, as the recorder saw it: the operation, the method and URL, the headers with Authorization masked, and the body gunzipped.
type Call struct {
	// Operation is the id of the operation: public.servers.view, ingest.metrics.push, request:GET /path.
	Operation string
	Method    string
	URL       string
	Header    http.Header
	Body      []byte
}

// Point is a metric point a push sent.
type Point struct {
	Metric     string
	MetricUUID string
	MetricType string
	Value      float64
	RecordedAt time.Time
}

// Line is a log line a push sent.
type Line struct {
	Message    string
	LogLevel   string
	StreamName string
	RawLine    string
	LoggedAt   time.Time
}

type queued struct {
	status int
	header http.Header
	body   []byte
	err    error
}

// Recorder is the fake transport of a client made by NewClient: it records every request and answers it from what the test queued.
type Recorder struct {
	t  testing.TB
	mu sync.Mutex

	calls  []Call
	queue  map[string][]queued
	points []Point
	lines  []Line
}

const (
	opMetricsPush = "ingest.metrics.push"
	opLogsPush    = "ingest.logs.push"
)

// Queue queues an answer for the next call of an operation: its status and body (see Envelope and Problem). Answers of one operation are used in the order queued.
func (r *Recorder) Queue(op string, status int, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue[op] = append(r.queue[op], queued{status: status, body: body})
}

// QueueResponse is Queue with the answer's headers too, such as Retry-After.
func (r *Recorder) QueueResponse(op string, status int, header http.Header, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue[op] = append(r.queue[op], queued{status: status, header: header, body: body})
}

// QueueError queues a failure to get an answer for the next call of an operation: the client sees a connection error with err as its cause.
func (r *Recorder) QueueError(op string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue[op] = append(r.queue[op], queued{err: err})
}

// Calls returns every request recorded, in order.
func (r *Recorder) Calls() []Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Call(nil), r.calls...)
}

func (r *Recorder) times(op string) int {
	n := 0
	for _, c := range r.Calls() {
		if c.Operation == op {
			n++
		}
	}
	return n
}

// AssertCalled fails the test unless the operation was called exactly times times.
func (r *Recorder) AssertCalled(t testing.TB, op string, times int) {
	t.Helper()
	if got := r.times(op); got != times {
		t.Errorf("watchtower15test: %s was called %d time(s), want %d", op, got, times)
	}
}

// AssertNotCalled fails the test if the operation was called.
func (r *Recorder) AssertNotCalled(t testing.TB, op string) {
	t.Helper()
	if got := r.times(op); got != 0 {
		t.Errorf("watchtower15test: %s was called %d time(s), want none", op, got)
	}
}

// PushedPoints returns the metric points every push sent, in order.
func (r *Recorder) PushedPoints() []Point {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Point(nil), r.points...)
}

// PushedLines returns the log lines every push sent, in order.
func (r *Recorder) PushedLines() []Line {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Line(nil), r.lines...)
}

// AssertNothingPushed fails the test if any point or line was pushed.
func (r *Recorder) AssertNothingPushed(t testing.TB) {
	t.Helper()
	if p, l := len(r.PushedPoints()), len(r.PushedLines()); p != 0 || l != 0 {
		t.Errorf("watchtower15test: %d point(s) and %d line(s) were pushed, want none", p, l)
	}
}

// RoundTrip records the request and answers it: from the queue; an ingest push with nothing queued with the synthetic 200 the real endpoint gives; anything else fails the
// test, naming the operation, and returns an error.
func (r *Recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		raw, _ = io.ReadAll(req.Body)
	}
	op := requestconfig.OperationFrom(req.Context())
	body := raw
	if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
		if plain, err := io.ReadAll(zr); err == nil {
			body = plain
		}
	}
	header := req.Header.Clone()
	if auth := header.Get("Authorization"); auth != "" {
		header.Set("Authorization", "Bearer "+credentials.Mask(strings.TrimPrefix(auth, "Bearer ")))
	}
	r.mu.Lock()
	r.calls = append(r.calls, Call{Operation: op, Method: req.Method, URL: req.URL.String(), Header: header, Body: body})
	n := 0
	switch op {
	case opMetricsPush:
		n = r.recordPoints(body)
	case opLogsPush:
		n = r.recordLines(body)
	}
	var q *queued
	if list := r.queue[op]; len(list) > 0 {
		q = &list[0]
		r.queue[op] = list[1:]
	}
	r.mu.Unlock()

	switch {
	case q != nil && q.err != nil:
		return nil, q.err
	case q != nil:
		resp := response(req, q.status, q.body)
		for k, vs := range q.header {
			resp.Header[http.CanonicalHeaderKey(k)] = vs
		}
		return resp, nil
	case op == opMetricsPush:
		return response(req, 200, syntheticMetrics(len(r.PushedPoints()), n)), nil
	case op == opLogsPush:
		return response(req, 200, []byte(fmt.Sprintf(`{"status":"success","status_code":200,"data":{"accepted":true,"lines":%d,"batch_id":"watchtower15test"}}`, n))), nil
	}
	r.t.Errorf("watchtower15test: no answer is queued for the operation %q (%s %s): call Recorder.Queue first", op, req.Method, req.URL.Path)
	return nil, errors.New("watchtower15test: no answer queued for " + op)
}

func response(req *http.Request, status int, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}
}

func (r *Recorder) recordPoints(body []byte) int {
	var env struct {
		Points []struct {
			Metric     string   `json:"metric"`
			MetricUUID string   `json:"metric_uuid"`
			MetricType string   `json:"metric_type"`
			Value      float64  `json:"value"`
			RecordedAt *float64 `json:"recorded_at"`
		} `json:"points"`
	}
	if json.Unmarshal(body, &env) != nil {
		return 0
	}
	for _, p := range env.Points {
		pt := Point{Metric: p.Metric, MetricUUID: p.MetricUUID, MetricType: p.MetricType, Value: p.Value}
		if p.RecordedAt != nil {
			pt.RecordedAt = time.UnixMilli(int64(*p.RecordedAt)).UTC()
		}
		r.points = append(r.points, pt)
	}
	return len(env.Points)
}

func (r *Recorder) recordLines(body []byte) int {
	var env struct {
		Lines []struct {
			Message    string          `json:"message"`
			LogLevel   string          `json:"log_level"`
			StreamName string          `json:"stream_name"`
			RawLine    string          `json:"raw_line"`
			LoggedAt   json.RawMessage `json:"logged_at"`
		} `json:"lines"`
	}
	if json.Unmarshal(body, &env) != nil {
		return 0
	}
	for _, l := range env.Lines {
		line := Line{Message: l.Message, LogLevel: l.LogLevel, StreamName: l.StreamName, RawLine: l.RawLine}
		var ms int64
		var text string
		switch {
		case json.Unmarshal(l.LoggedAt, &ms) == nil && ms != 0:
			line.LoggedAt = time.UnixMilli(ms).UTC()
		case json.Unmarshal(l.LoggedAt, &text) == nil:
			if at, err := time.Parse("2006-01-02T15:04:05.000Z", text); err == nil {
				line.LoggedAt = at
			}
		}
		r.lines = append(r.lines, line)
	}
	return len(env.Lines)
}

// reasons are every reason a metric push can reject a point for, each present at 0 in the synthetic answer.
var reasons = []watchtower15.RejectionReason{
	watchtower15.RejectionReasonAmbiguousIdentifier, watchtower15.RejectionReasonBadMetricKey, watchtower15.RejectionReasonBadMetricType, watchtower15.RejectionReasonFutureTimestamp,
	watchtower15.RejectionReasonMetricAwaitingApproval, watchtower15.RejectionReasonMetricCreateBusy, watchtower15.RejectionReasonMetricKeyDeleted, watchtower15.RejectionReasonMissingIdempotencyKey,
	watchtower15.RejectionReasonNegativeOnCountMetric, watchtower15.RejectionReasonNonNumeric, watchtower15.RejectionReasonOverBackfillBudget, watchtower15.RejectionReasonOverMetricCap,
	watchtower15.RejectionReasonOverPointRate, watchtower15.RejectionReasonTooOld, watchtower15.RejectionReasonUnknownMetricUUID,
}

func syntheticMetrics(_, n int) []byte {
	rejected := map[string]int{}
	for _, reason := range reasons {
		rejected[string(reason)] = 0
	}
	b, _ := json.Marshal(map[string]any{"status": "success", "status_code": 200, "data": map[string]any{"accepted": true, "points": n, "batch_id": "watchtower15test", "rejected": rejected}})
	return b
}
