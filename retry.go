package watchtower15

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
)

// The retry policies of the operation table (D11): what an operation may safely send again.
const (
	policyRead            = "read"
	policyIdempotentWrite = "idempotent_write"
	policyConnectOnly     = "connect_only"
)

// sendSpec is one call to send: what to send, to which API, with which credential and under which retry policy.
type sendSpec struct {
	api        string
	op         string
	method     string
	url        string
	credential string
	policy     string
	header     http.Header
	body       []byte
	// empty means a 204 with no body is a success.
	empty    bool
	settings *callSettings
}

// deprecationSeen holds the operations whose Deprecation or Sunset header was already logged: once per operation per process.
var deprecationSeen sync.Map

// jitter is the wait before retry n (1 for the first): full jitter, rand(0, min(8 s, 0.5 s × 2^(n-1))), the bounds from the house table.
func (c *core) jitter(n int) time.Duration {
	r := house().Retry
	limit := math.Min(float64(r.BackoffCapMS), float64(r.BackoffBaseMS)*math.Pow(2, float64(n-1)))
	if c.randFloat != nil {
		return time.Duration(c.randFloat() * limit * float64(time.Millisecond))
	}
	return time.Duration(rand.Float64() * limit * float64(time.Millisecond)) //nolint:gosec // retry jitter is no secret
}

// retryConnection reports whether a failure to get an answer is retried: not a body that was too large; a connect-only operation only when the request was not sent.
func retryConnection(policy string, ce *ConnectionError) bool {
	if ce.TooLarge {
		return false
	}
	if policy == policyConnectOnly {
		return !ce.Sent
	}
	return true
}

// retryStatus reports whether an answer's status is retried, whatever its body but for the two limits a retry cannot lift.
func retryStatus(policy string, res *transport.Result) bool {
	if policy == policyConnectOnly {
		return false
	}
	switch s := res.Status; {
	case s == 408:
		return true
	case s == 429:
		switch codeOf(problemShape(res.Body)) {
		case "daily_limit_reached", "log_volume_limit_reached":
			return false
		}
		return true
	case s == 502 || s == 503 || s == 504:
		return true
	case policy == policyIdempotentWrite && s >= 500 && s <= 599:
		return true
	}
	return false
}

// send sends a request until it succeeds, fails for good or runs out of retries, and fills the call's ResponseInfo from the last answer. A success is the answer;
// anything else is a *ConnectionError, an *Error or a *ConfigError.
func (c *core) send(ctx context.Context, s *sendSpec) (*transport.Result, ResponseInfo, error) {
	req := &request{op: s.op, method: s.method, url: s.url, header: s.header, body: s.body}
	maxWait := time.Duration(house().Retry.MaxRetryWaitS) * time.Second
	if s.settings.maxRetryWait > 0 {
		maxWait = s.settings.maxRetryWait
	}
	for attempt := 1; ; attempt++ {
		bearer, err := c.credential(ctx, s.credential)
		if err != nil {
			return nil, ResponseInfo{}, err
		}
		res, err := c.attempt(ctx, req, bearer, s.settings.timeout)
		if err != nil {
			var ce *ConnectionError
			if ctx.Err() == nil && errors.As(err, &ce) && attempt <= s.settings.retries && retryConnection(s.policy, ce) {
				wait := c.jitter(attempt)
				c.logRetry(s.op, "connection error", attempt, wait)
				if serr := c.clock.Sleep(ctx, wait); serr != nil {
					return nil, ResponseInfo{}, fmt.Errorf("watchtower15: %s: waiting to retry: %w", s.op, serr)
				}
				continue
			}
			return nil, ResponseInfo{}, err
		}
		info := newResponseInfo(res, s.op)
		c.noteDeprecation(s.op, res.Header)
		if s.settings.into != nil {
			*s.settings.into = info
		}
		if s.empty && res.Status == http.StatusNoContent && len(res.Body) == 0 {
			return res, info, nil
		}
		if isSuccess(s.api, res) {
			return res, info, nil
		}
		if attempt <= s.settings.retries && retryStatus(s.policy, res) {
			var wait time.Duration
			switch ra := strings.TrimSpace(res.Header.Get("Retry-After")); {
			case ra != "":
				wait = retryAfter(res.Header, c.clock.Now())
			case res.Status == http.StatusTooManyRequests && s.api == apiIngest:
				wait = time.Duration(house().Retry.Ingest429WaitS) * time.Second
			default:
				wait = c.jitter(attempt)
			}
			if wait <= maxWait {
				c.logRetry(s.op, "HTTP "+strconv.Itoa(res.Status), attempt, wait)
				if serr := c.clock.Sleep(ctx, wait); serr != nil {
					return nil, info, fmt.Errorf("watchtower15: %s: waiting to retry: %w", s.op, serr)
				}
				continue
			}
		}
		failure := newError(s.api, s.op, res, c.clock.Now())
		if failure.Kind() == "authentication" && s.credential == "metrics_token" {
			c.secrets.forgetMetrics()
		}
		return nil, info, failure
	}
}

func (c *core) logRetry(op, reason string, attempt int, wait time.Duration) {
	c.logger.Info("watchtower15: retrying", "wt15_sdk", true, "operation", op, "reason", reason, "attempt", attempt, "wait", wait)
}

// noteDeprecation logs a Deprecation or Sunset header once per operation per process, at Warn.
func (c *core) noteDeprecation(op string, h http.Header) {
	dep, sun := h.Get("Deprecation"), h.Get("Sunset")
	if dep == "" && sun == "" {
		return
	}
	if _, seen := deprecationSeen.LoadOrStore(op, true); seen {
		return
	}
	c.logger.Warn("watchtower15: the operation is deprecated or has a sunset date", "wt15_sdk", true, "operation", op, "deprecation", dep, "sunset", sun)
}

// newResponseInfo reads the raw side of an answer.
func newResponseInfo(res *transport.Result, op string) ResponseInfo {
	info := ResponseInfo{StatusCode: res.Status, Header: res.Header.Clone(), RequestID: res.Header.Get("X-Request-Id"), Operation: op, Body: res.Body,
		Replayed: strings.EqualFold(res.Header.Get("Idempotent-Replayed"), "true")}
	if info.RequestID == "" {
		if m := problemShape(res.Body); m != nil {
			info.RequestID = str(m, "request_id")
		}
	}
	if limit, err := strconv.ParseInt(strings.TrimSpace(res.Header.Get("X-RateLimit-Limit")), 10, 64); err == nil {
		rl := &RateLimit{Limit: limit}
		if n, err := strconv.ParseInt(strings.TrimSpace(res.Header.Get("X-RateLimit-Remaining")), 10, 64); err == nil {
			rl.Remaining = n
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(res.Header.Get("X-RateLimit-Reset")), 10, 64); err == nil {
			rl.ResetAt = time.Unix(n, 0).UTC()
		}
		info.RateLimit = rl
	}
	return info
}
