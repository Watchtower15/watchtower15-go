package wt15slog

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/internal/breaker"
	"github.com/watchtower15/watchtower15-go/v2/internal/clientlink"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const (
	hourMs  = 3_600_000
	holdMs  = 60_000
	probeMs = 10_000
	// batchLines and batchBytes are the sizes at which a batch is sent without waiting for the interval.
	batchLines = 1000
	batchBytes = 5_000_000
)

var streamName = regexp.MustCompile(`^[A-Za-z0-9._/@:+-]{1,255}$`)

// maxRetryWait is the longest wait before a retry that a log push takes: two seconds.
var maxRetryWait = requestconfig.NewOption("withMaxRetryWait", false, func(c *requestconfig.RequestConfig) error {
	c.MaxRetryWait = 2 * time.Second
	return nil
})

// shipper owns the queue, the goroutine and everything after the mapping of a record to a line: the client, the token's hash, the breaker, the push, the counts by
// reason, the stop or hold a failure opens, and the one report.
type shipper struct {
	client   *watchtower15.Client
	info     clientlink.Info
	breaker  *breaker.Store
	size     int
	interval time.Duration

	mu      sync.Mutex
	queue   []watchtower15.LogLine
	bytes   int
	pending map[string]int
	closed  bool

	shipMu sync.Mutex
	wake   chan struct{}
	stop   chan struct{}
	done   chan struct{}
}

func newShipper(client *watchtower15.Client, info clientlink.Info, store *breaker.Store, size int, interval time.Duration, manual bool) *shipper {
	s := &shipper{client: client, info: info, breaker: store, size: size, interval: interval, pending: map[string]int{}}
	if !manual {
		s.wake = make(chan struct{}, 1)
		s.stop = make(chan struct{})
		s.done = make(chan struct{})
		go s.loop()
	}
	return s
}

// enqueue queues a line; a full queue drops it and counts overflow, a closed handler drops it and counts closed. It never blocks.
func (s *shipper) enqueue(line watchtower15.LogLine) {
	s.mu.Lock()
	switch {
	case s.closed:
		s.pending["closed"]++
	case len(s.queue) >= s.size:
		s.pending["overflow"]++
	default:
		s.queue = append(s.queue, line)
		s.bytes += len(line.Message) + len(line.StreamName) + 64
		if s.wake != nil && (len(s.queue) >= batchLines || s.bytes >= batchBytes) {
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
	}
	s.mu.Unlock()
}

// loop sends a batch when 1,000 lines or 5,000,000 bytes are queued, or every interval, waiting on a real timer.
func (s *shipper) loop() {
	defer close(s.done)
	timer := time.NewTimer(s.interval)
	defer timer.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-timer.C:
		case <-s.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		s.flush(context.Background())
		timer.Reset(s.interval)
	}
}

func (s *shipper) drain() ([]watchtower15.LogLine, map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lines, pending := s.queue, s.pending
	s.queue, s.bytes, s.pending = nil, 0, map[string]int{}
	return lines, pending
}

// flush sends what is queued now, in one push that the client cuts into chunks, and answers the report.
func (s *shipper) flush(ctx context.Context) FlushReport {
	s.shipMu.Lock()
	defer s.shipMu.Unlock()
	lines, pending := s.drain()
	notSent := map[string]int{}
	sent := 0
	if len(lines) > 0 || len(pending) > 0 {
		counts := s.ship(ctx, lines, pending)
		unsent := 0
		for reason, n := range counts {
			notSent[reason] = n
			if _, extra := pending[reason]; !extra {
				unsent += n
			}
		}
		sent = len(lines) - unsent
		if sent < 0 {
			sent = 0
		}
	}
	return FlushReport{LinesSent: sent, NotSent: notSent}
}

func (s *shipper) close(ctx context.Context) FlushReport {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if !already && s.stop != nil {
		close(s.stop)
		<-s.done
	}
	return s.flush(ctx)
}

func (s *shipper) nowMs() int64 { return s.info.Clock.Now().UnixMilli() }

// ship sends the lines and counts what fails by reason; the pending counts (overflow, closed) join the report. It never panics.
func (s *shipper) ship(ctx context.Context, lines []watchtower15.LogLine, pending map[string]int) (counts map[string]int) {
	counts = map[string]int{}
	for reason, n := range pending {
		counts[reason] += n
	}
	standing := map[string]bool{}
	until := int64(-1)
	key := "none"
	func() {
		defer func() {
			if r := recover(); r != nil {
				counts["internal"] += len(lines)
			}
		}()
		s.run(ctx, lines, counts, standing, &until, &key)
	}()
	func() {
		defer func() { _ = recover() }()
		s.report(counts, standing, until, key)
	}()
	return counts
}

func (s *shipper) run(ctx context.Context, lines []watchtower15.LogLine, counts map[string]int, standing map[string]bool, until *int64, key *string) {
	if len(lines) == 0 {
		return
	}
	hash := s.info.LogsTokenHash
	if hash == "" {
		counts["missing_token"] += len(lines)
		standing["missing_token"] = true
		return
	}
	*key = hash
	now := s.nowMs()
	entry, had := s.breaker.Read(hash)
	if had && entry.UntilMs > now {
		reason := "held"
		if entry.Reason == "volume_limit" {
			reason = "volume_limit"
		}
		counts[reason] += len(lines)
		standing[reason] = true
		return
	}
	send := make([]watchtower15.LogLine, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l.Message) == "" {
			counts["invalid_payload"]++
			continue
		}
		if l.StreamName != "" && !streamName.MatchString(l.StreamName) {
			l.StreamName = ""
		}
		send = append(send, l)
	}
	if len(send) == 0 {
		return
	}
	var probeUntil int64
	if had {
		probeUntil = now + probeMs
		s.breaker.Open(hash, probeUntil, entry.Reason)
	}
	opened := s.push(ctx, send, hash, counts, standing, until)
	if !opened && probeUntil != 0 {
		s.breaker.Clear(hash, probeUntil)
	}
}

// push sends the lines and counts what fails; it answers whether a stop or a hold was written.
func (s *shipper) push(ctx context.Context, send []watchtower15.LogLine, hash string, counts map[string]int, standing map[string]bool, until *int64) bool {
	_, err := s.client.Ingest.Logs.Push(ctx, send, option.WithRequestTimeout(3*time.Second), option.WithMaxRetries(1), maxRetryWait)
	if err == nil {
		return false
	}
	return s.failed(err, len(send), hash, counts, standing, until)
}

func unsent(e *watchtower15.Error, total int) int {
	accepted := 0
	if e != nil && e.Partial != nil {
		accepted = e.Partial.Sent
	}
	return max(0, total-accepted)
}

// failed counts a failed push by reason and writes the stop or hold it asks for (PHP's table); it answers whether one was written.
func (s *shipper) failed(err error, total int, hash string, counts map[string]int, standing map[string]bool, until *int64) bool {
	var invalid *watchtower15.InvalidPayloadError
	var cfg *watchtower15.ConfigError
	var conn *watchtower15.ConnectionError
	var api *watchtower15.Error
	now := s.nowMs()
	open := func(untilMs int64, reason string) {
		s.breaker.Open(hash, untilMs, reason)
		*until = min(untilMs, s.nowMs()+hourMs)
	}
	switch {
	case errors.As(err, &invalid):
		counts["invalid_payload"] += total
		return false
	case errors.As(err, &cfg):
		counts["config"] += total
		standing["config"] = true
		return false
	case errors.As(err, &api):
		n := unsent(api, total)
		switch {
		case errors.Is(err, watchtower15.ErrLogVolumeLimit):
			counts["volume_limit"] += n
			var at int64
			switch {
			case api.RetryAfter > 0:
				at = now + api.RetryAfter.Milliseconds()
			case api.ResumesAt != nil:
				at = api.ResumesAt.UnixMilli()
			default:
				at = now + hourMs
			}
			open(min(at, now+hourMs), "volume_limit")
			return true
		case errors.Is(err, watchtower15.ErrRateLimited):
			counts["rate_limited"] += n
			wait := int64(holdMs)
			if api.RetryAfter > 0 {
				wait = api.RetryAfter.Milliseconds()
			}
			open(now+wait, "held")
			return true
		}
		reason := "rejected_" + strconv.Itoa(api.StatusCode)
		counts[reason] += n
		if api.StatusCode == 403 || api.StatusCode >= 500 {
			open(now+holdMs, "held")
			return true
		}
		if errors.Is(err, watchtower15.ErrUnexpectedResponse) || api.StatusCode < 400 || api.StatusCode == 404 {
			standing[reason] = true
		}
		return false
	case errors.As(err, &conn):
		counts["connection"] += total
		open(now+holdMs, "held")
		return true
	}
	counts["internal"] += total
	return false
}

// report logs at most one record per flush: the delivery failures, and the standing conditions not reported within the hour.
func (s *shipper) report(counts map[string]int, standing map[string]bool, until int64, key string) {
	if len(counts) == 0 {
		return
	}
	now := s.nowMs()
	due := map[string]int{}
	for reason, n := range counts {
		if !standing[reason] {
			due[reason] = n
			continue
		}
		if last, ok := s.breaker.LastReported(key, reason); !ok || now-last >= hourMs {
			due[reason] = n
			s.breaker.MarkReported(key, reason, now)
		}
	}
	if len(due) == 0 || s.info.Logger == nil {
		return
	}
	reasons := make([]string, 0, len(due))
	for r := range due {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	pairs := make([]string, len(reasons))
	for i, r := range reasons {
		pairs[i] = r + " " + strconv.Itoa(due[r])
	}
	attrs := []any{"wt15_sdk", true, "wt15_report", true, "wt15_lines", due}
	if until >= 0 {
		attrs = append(attrs, "wt15_until", time.UnixMilli(until).UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	s.info.Logger.Warn("watchtower15: logs: lines not sent: "+strings.Join(pairs, ", "), attrs...)
}
