package watchtower15

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// chunkPoints is the most points one request carries.
const chunkPoints = 1000

// flushRun is what one run did, folded into a FlushReport at its end.
type flushRun struct {
	bucketsSent    int
	bucketsEmpty   int
	bucketsDropped int
	chunksDropped  int
	requests       int
	points         int64
	rejected       map[string]int64
	stop           string
	heartbeatAdded bool
}

// flush runs one flush: it takes the run lock (a run in flight makes this one report "locked"), works, reads and resets the error counters, logs one Warn record when anything
// needs attention, and answers the report. A panic inside the run is recovered and counted internal.
func (a *Aggregator) flush(ctx context.Context, final bool) FlushReport {
	if !a.enabled {
		return FlushReport{Status: "disabled", Rejected: map[string]int64{}, Errors: map[string]int64{}, ConfigProblems: a.ConfigProblems()}
	}
	if !a.run.TryLock() {
		return FlushReport{Status: "locked", Rejected: map[string]int64{}, Errors: a.takeErrors(), ConfigProblems: a.ConfigProblems()}
	}
	defer a.run.Unlock()
	run := &flushRun{rejected: map[string]int64{}}
	func() {
		defer func() {
			if r := recover(); r != nil {
				run.stop = "internal"
				a.count("internal")
			}
		}()
		a.work(ctx, run, final)
	}()
	report := FlushReport{
		Status: "flushed", BucketsSent: run.bucketsSent, BucketsEmpty: run.bucketsEmpty, BucketsDropped: run.bucketsDropped, ChunksDropped: run.chunksDropped,
		Requests: run.requests, Points: run.points, Rejected: run.rejected, StopReason: run.stop, Errors: a.takeErrors(), ConfigProblems: a.ConfigProblems(),
		HeartbeatAdded: run.heartbeatAdded,
	}
	a.warn(report)
	return report
}

// work is PHP's Flusher::work: the heartbeat, the window of buckets, then one request per chunk of each, oldest first, within the request and time budgets.
func (a *Aggregator) work(ctx context.Context, run *flushRun, final bool) {
	h := house().Aggregator
	startedAt := a.c.clock.Now().Unix()
	current := startedAt / 60
	if a.heartbeat != "" {
		a.mu.Lock()
		a.bucketOf(current).counts[a.heartbeat]++
		a.mu.Unlock()
		run.heartbeatAdded = true
	}
	a.mu.Lock()
	last, hasLast := a.last, a.hasLast
	a.mu.Unlock()
	maxBuckets := int64(a.maxBuckets)
	closedNewest := (startedAt - 65) / 60
	newest := closedNewest
	if final {
		newest = current
	}
	// below the window: buckets older than maxBuckets are dropped, never sent
	lowTo := current - maxBuckets - 1
	lowFrom := current - maxBuckets - 60
	if hasLast && last+1 > lowFrom {
		lowFrom = last + 1
	}
	if lowFrom <= lowTo {
		for b := lowFrom; b <= lowTo; b++ {
			if a.hasData(b) {
				a.forget(b)
				a.count("dropped_age")
				run.bucketsDropped++
			}
		}
		a.markFlushed(lowTo)
		last, hasLast = lowTo, true
	}
	from := current - maxBuckets
	if hasLast && last+1 > from {
		from = last + 1
	}
	deadline := int64(h.DeadlineS)
	for b := from; b <= newest; b++ {
		points := a.points(b)
		if len(points) == 0 {
			a.forget(b)
			if b <= closedNewest {
				a.markFlushed(b)
			}
			run.bucketsEmpty++
			continue
		}
		if run.requests >= a.maxRequests || a.c.clock.Now().Unix()-startedAt >= deadline {
			run.stop = "max_requests"
			return
		}
		open := b > closedNewest
		sent := false
		for index := 0; index*chunkPoints < len(points); index++ {
			if a.c.clock.Now().Unix()-startedAt >= deadline {
				run.stop = "max_requests"
				return
			}
			end := min((index+1)*chunkPoints, len(points))
			switch outcome := a.send(ctx, run, b, index, points[index*chunkPoints:end], open); outcome {
			case "done":
				sent = true
			case "dropped":
			default:
				run.stop = outcome
				return
			}
		}
		a.forget(b)
		if open {
			a.mu.Lock()
			a.openSent[b]++
			a.mu.Unlock()
		} else {
			a.markFlushed(b)
		}
		if sent {
			run.bucketsSent++
		}
	}
}

func (a *Aggregator) hasData(b int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	bk := a.buckets[b]
	return bk != nil && (len(bk.counts) > 0 || len(bk.levels) > 0)
}

func (a *Aggregator) forget(b int64) {
	a.mu.Lock()
	delete(a.buckets, b)
	a.mu.Unlock()
}

func (a *Aggregator) markFlushed(b int64) {
	a.mu.Lock()
	a.last, a.hasLast = b, true
	a.mu.Unlock()
}

// points are a bucket's points sorted by key: a count's sum (when not zero) typed by the allow-list or count, a level's last value typed level; a key that is both
// sends its count and counts type_conflict.
func (a *Aggregator) points(b int64) []MetricPoint {
	a.mu.Lock()
	bk := a.buckets[b]
	var counts map[string]int64
	var levels map[string]float64
	if bk != nil {
		counts = make(map[string]int64, len(bk.counts))
		for k, v := range bk.counts {
			counts[k] = v
		}
		levels = make(map[string]float64, len(bk.levels))
		for k, v := range bk.levels {
			levels[k] = v
		}
	}
	a.mu.Unlock()
	at := b * 60 * 1000
	byKey := map[string]MetricPoint{}
	typeOf := func(key string, def MetricType) MetricType {
		if t, ok := a.allow[key]; ok {
			return t
		}
		return def
	}
	for key, sum := range counts {
		if sum != 0 {
			byKey[key] = MetricPoint{Metric: key, Value: float64(sum), MetricType: typeOf(key, MetricTypeCount), RecordedAt: msTime(at)}
		}
	}
	for key, v := range levels {
		if _, both := counts[key]; both {
			a.count("type_conflict")
			continue
		}
		byKey[key] = MetricPoint{Metric: key, Value: v, MetricType: typeOf(key, MetricTypeLevel), RecordedAt: msTime(at)}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MetricPoint, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

// send pushes one chunk of a bucket with its frozen key and no retry, and answers "done", "dropped" or a stop reason (D13's table, first match winning).
func (a *Aggregator) send(ctx context.Context, run *flushRun, b int64, index int, chunk []MetricPoint, open bool) (outcome string) {
	defer func() {
		if r := recover(); r != nil {
			a.count("internal")
			outcome = "internal"
		}
	}()
	items := make([][]byte, 0, len(chunk))
	for _, p := range chunk {
		enc, err := marshalLiteral(p)
		if err != nil {
			return a.drop(run)
		}
		items = append(items, enc)
	}
	body := append(append([]byte{'['}, joinComma(items)...), ']')
	token, err := a.c.credential(ctx, credentials.KindMetricsToken)
	if err != nil {
		return a.outcome(run, err)
	}
	sum := sha256.Sum256([]byte(token))
	instance := sha256.Sum256([]byte(a.instance))
	bodyHash := sha256.Sum256(body)
	material := hex.EncodeToString(sum[:]) + "|" + hex.EncodeToString(instance[:]) + "|60|" + strconv.FormatInt(b, 10) + "|" + strconv.Itoa(index) + "|" + hex.EncodeToString(bodyHash[:])
	if open {
		a.mu.Lock()
		n := a.openSent[b]
		a.mu.Unlock()
		material += "|o" + strconv.Itoa(n)
	}
	digest := sha256.Sum256([]byte(material))
	key := "wt15agg-" + hex.EncodeToString(digest[:])
	run.requests++
	result, err := a.pub.Push(ctx, chunk, option.WithIdempotencyKey(key), option.WithMaxRetries(0), option.WithRequestTimeout(a.timeout))
	if err != nil {
		return a.outcome(run, err)
	}
	run.points += result.Count
	for reason, n := range result.Rejected {
		if n > 0 {
			run.rejected[string(reason)] += n
		}
	}
	return "done"
}

func joinComma(items [][]byte) []byte {
	var out []byte
	for i, it := range items {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, it...)
	}
	return out
}

func (a *Aggregator) drop(run *flushRun) string {
	a.count("dropped_rejected")
	run.chunksDropped++
	return "dropped"
}

// outcome is D13's status table: what an error of a push means for the run.
func (a *Aggregator) outcome(run *flushRun, err error) string {
	var invalid *InvalidPayloadError
	var jerr *json.UnsupportedValueError
	if errors.As(err, &invalid) || errors.As(err, &jerr) {
		return a.drop(run)
	}
	var cfg *ConfigError
	var conn *ConnectionError
	var api *Error
	switch {
	case errors.Is(err, ErrAuthentication):
		a.count("auth")
		return "auth"
	case errors.As(err, &cfg):
		a.count("config")
		return "config"
	case errors.As(err, &conn):
		a.count("transport")
		return "transport"
	case errors.As(err, &api):
		switch {
		case errors.Is(err, ErrUnexpectedResponse):
			if api.StatusCode >= 300 && api.StatusCode <= 399 {
				a.count("redirect")
				return "redirect"
			}
			a.count("transport")
			return "transport"
		case errors.Is(err, ErrRateLimited), errors.Is(err, ErrServer), errors.Is(err, ErrServiceUnavailable), api.StatusCode == 408:
			a.count("transport")
			return "transport"
		case api.StatusCode >= 400 && api.StatusCode <= 499:
			return a.drop(run)
		}
	}
	a.count("internal")
	return "internal"
}

// warn logs one Warn record when anything needs attention: counts and reasons only, never a value, a token or a body.
func (a *Aggregator) warn(r FlushReport) {
	if len(r.Errors) == 0 && r.StopReason == "" && len(r.Rejected) == 0 && len(r.ConfigProblems) == 0 {
		return
	}
	a.c.logger.Warn("watchtower15: the metrics flush needs attention", "wt15_sdk", true, "stop_reason", r.StopReason, "errors", r.Errors, "rejected", r.Rejected,
		"config_problems", r.ConfigProblems, "requests", r.Requests, "points", r.Points)
}
