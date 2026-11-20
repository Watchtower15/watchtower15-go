package watchtower15

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

var metricKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// AggregatorOptions configures an Aggregator. A zero field takes its default; only a non-zero value outside its bounds is clamped.
type AggregatorOptions struct {
	// AllowList names the metric keys the aggregator accepts, each with its type (the one MetricType): count or level. A nil map switches the check off. An entry with an
	// invalid key or another type is disabled and named by ConfigProblems.
	AllowList map[string]MetricType

	// Heartbeat is a count key incremented once in every flush run, so a stopped pipe shows as silence.
	Heartbeat string

	// Disabled makes every call a no-op: nothing is stored and nothing is sent.
	Disabled bool

	// ManualFlush starts no goroutine: buckets wait for Flush, FlushFinal or Close (AWS Lambda, where a frozen goroutine sends nothing; tests).
	ManualFlush bool

	// MaxBuckets is the number of closed buckets kept for sending: 60 by default, from 2 to 1,440; older ones are dropped.
	MaxBuckets int

	// MaxRequests is the most requests one run makes: 10 by default, from 1 to 60.
	MaxRequests int

	// Timeout is the time one request may take: 3 seconds by default, from 0.5 to 10 seconds.
	Timeout time.Duration
}

type bucket struct {
	counts map[string]int64
	levels map[string]float64
}

// Aggregator sums counts and keeps the last level of each metric key per minute, in memory, and sends the closed minutes to WatchTower15 on a goroutine of its own. It
// is safe for concurrent use, never panics and never blocks on I/O: build one and share it, and call Close at shutdown (or FlushFinal before a serverless handler
// returns). A crash loses what is in memory, up to a minute of counts. A nil *Aggregator is a no-op.
type Aggregator struct {
	c           *core
	pub         *MetricsPublisher
	instance    string
	allow       map[string]MetricType
	heartbeat   string
	enabled     bool
	manual      bool
	maxBuckets  int
	maxRequests int
	timeout     time.Duration
	problems    []string

	mu       sync.Mutex
	buckets  map[int64]*bucket
	errs     map[string]int64
	last     int64
	hasLast  bool
	openSent map[int64]int

	run    sync.Mutex
	closed atomic.Bool
	stop   chan struct{}
	done   chan struct{}
}

// NewAggregator builds an aggregator on a client and, unless ManualFlush is set, starts its goroutine: it wakes at second 5 of every minute and sends the closed
// buckets. Never start one at package load: build it at start-up, so the heartbeat flows before the first increment.
func NewAggregator(client *Client, opts AggregatorOptions) *Aggregator {
	h := house().Aggregator
	a := &Aggregator{c: client.core, pub: client.Ingest.Metrics, enabled: !opts.Disabled, manual: opts.ManualFlush, buckets: map[int64]*bucket{}, errs: map[string]int64{}, openSent: map[int64]int{}}
	var id [16]byte
	if _, err := rand.Read(id[:]); err == nil {
		a.instance = hex.EncodeToString(id[:])
	}
	a.maxBuckets = clamp(opts.MaxBuckets, h.MaxBuckets, h.MaxBucketsClamp[0], h.MaxBucketsClamp[1])
	a.maxRequests = clamp(opts.MaxRequests, h.MaxRequests, h.MaxRequestsClamp[0], h.MaxRequestsClamp[1])
	a.timeout = opts.Timeout
	if a.timeout == 0 {
		a.timeout = time.Duration(h.TimeoutS) * time.Second
	}
	a.timeout = min(max(a.timeout, 500*time.Millisecond), 10*time.Second)
	if opts.AllowList != nil {
		a.allow = map[string]MetricType{}
		for key, typ := range opts.AllowList {
			switch {
			case !validMetricKey(key):
				a.problems = append(a.problems, "allow-list entry `"+key+"` has an invalid key and is disabled")
			case typ != MetricTypeCount && typ != MetricTypeLevel:
				a.problems = append(a.problems, "allow-list entry `"+key+"` has a type that is not count or level and is disabled")
			default:
				a.allow[key] = typ
			}
		}
	}
	if opts.Heartbeat != "" {
		if validMetricKey(opts.Heartbeat) {
			a.heartbeat = opts.Heartbeat
		} else {
			a.problems = append(a.problems, "the heartbeat key `"+opts.Heartbeat+"` is invalid and the heartbeat is disabled")
		}
	}
	sortStrings(a.problems)
	if a.enabled && !a.manual {
		a.stop = make(chan struct{})
		a.done = make(chan struct{})
		go a.loop()
	}
	return a
}

// clamp is PHP's rule: zero takes the default, anything else is held between the bounds.
func clamp(v, def, lo, hi int) int {
	if v == 0 {
		v = def
	}
	return min(max(v, lo), hi)
}

func validMetricKey(key string) bool { return len(key) <= 100 && metricKey.MatchString(key) }

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ConfigProblems names each allow-list entry and the heartbeat key the aggregator refused, and why, so a misspelt entry is a message rather than silence.
func (a *Aggregator) ConfigProblems() []string {
	if a == nil {
		return nil
	}
	return append([]string(nil), a.problems...)
}

func (a *Aggregator) count(reason string) {
	a.mu.Lock()
	a.errs[reason]++
	a.mu.Unlock()
}

// takeErrors reads and resets the error counters.
func (a *Aggregator) takeErrors() map[string]int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.errs
	a.errs = map[string]int64{}
	return out
}

func (a *Aggregator) allowed(key string, typ MetricType) bool {
	if a.allow == nil {
		return true
	}
	if typ == MetricTypeCount && key == a.heartbeat {
		return true
	}
	return a.allow[key] == typ
}

func (a *Aggregator) bucketOf(id int64) *bucket {
	b := a.buckets[id]
	if b == nil {
		b = &bucket{counts: map[string]int64{}, levels: map[string]float64{}}
		a.buckets[id] = b
	}
	return b
}

// Increment adds by to the count of key in the current minute. A key that is not 1 to 100 characters of letters, digits, . _ - starting with a letter or digit, a negative
// by and a key the allow-list does not hold as a count are refused and counted (invalid_key, negative_count, not_allowed); a zero by is ignored. It takes a lock and
// touches a map, never blocks on I/O and never panics.
func (a *Aggregator) Increment(key string, by int64) {
	if a == nil || !a.enabled || a.closed.Load() {
		return
	}
	defer func() { _ = recover() }()
	switch {
	case !validMetricKey(key):
		a.count("invalid_key")
		return
	case by < 0:
		a.count("negative_count")
		return
	case by == 0:
		return
	case !a.allowed(key, MetricTypeCount):
		a.count("not_allowed")
		return
	}
	now := a.c.clock.Now()
	id := now.Unix() / 60
	a.mu.Lock()
	a.bucketOf(id).counts[key] += by
	late := a.c.clock.Now().Unix() >= (id+1)*60+int64(house().Aggregator.CloseGraceS)
	a.mu.Unlock()
	if late {
		a.count("late_write")
	}
}

// Gauge sets the level of key in the current minute; the last value of the minute is sent. A key refused as Increment refuses it, a value that is not finite
// (invalid_value) and a key the allow-list does not hold as a level (not_allowed) are counted and ignored. A key both incremented and gauged in one minute sends its count
// and counts type_conflict.
func (a *Aggregator) Gauge(key string, v float64) {
	if a == nil || !a.enabled || a.closed.Load() {
		return
	}
	defer func() { _ = recover() }()
	switch {
	case !validMetricKey(key):
		a.count("invalid_key")
		return
	case math.IsNaN(v) || math.IsInf(v, 0):
		a.count("invalid_value")
		return
	case !a.allowed(key, MetricTypeLevel):
		a.count("not_allowed")
		return
	}
	id := a.c.clock.Now().Unix() / 60
	a.mu.Lock()
	a.bucketOf(id).levels[key] = v
	late := a.c.clock.Now().Unix() >= (id+1)*60+int64(house().Aggregator.CloseGraceS)
	a.mu.Unlock()
	if late {
		a.count("late_write")
	}
}

// loop wakes at second 5 of every minute on a real timer, and asks the client's clock what is due.
func (a *Aggregator) loop() {
	defer close(a.done)
	grace := time.Duration(house().Aggregator.CloseGraceS) * time.Second
	for {
		now := a.c.clock.Now()
		next := now.Truncate(time.Minute).Add(time.Minute + grace)
		timer := time.NewTimer(next.Sub(now))
		select {
		case <-a.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(house().Aggregator.DeadlineS)*time.Second)
		a.flush(ctx, false)
		cancel()
	}
}

// Flush sends the closed buckets now.
func (a *Aggregator) Flush(ctx context.Context) FlushReport {
	if a == nil {
		return FlushReport{Status: "disabled"}
	}
	return a.flush(ctx, false)
}

// FlushFinal sends the closed buckets and the open one too, before a handler returns: an open bucket goes under a key that carries how many times it was sent open, so
// a later flush's delta never repeats an earlier body's key. The loop keeps running.
func (a *Aggregator) FlushFinal(ctx context.Context) FlushReport {
	if a == nil {
		return FlushReport{Status: "disabled"}
	}
	return a.flush(ctx, true)
}

// Close stops the loop and runs a final flush; later calls, and later increments, do nothing.
func (a *Aggregator) Close(ctx context.Context) FlushReport {
	if a == nil {
		return FlushReport{Status: "disabled"}
	}
	if !a.closed.CompareAndSwap(false, true) {
		return FlushReport{Status: "disabled"}
	}
	if a.stop != nil {
		close(a.stop)
		<-a.done
	}
	return a.flush(ctx, true)
}

// msTime is an instant given as epoch milliseconds.
func msTime(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
