// Package requestconfig holds the resolved configuration of a client or a call, and the types that both the root package and
// package option name, so that option never imports the root (D2).
package requestconfig

import (
	"context"
	"net/http"
	"net/http/httptrace"
	"time"
)

// Clock is the SDK's clock seam: every time it reads goes through Now and every wait through Sleep (D33).
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// Sleep waits for d, or returns the context's error when the context ends first.
	Sleep(ctx context.Context, d time.Duration) error
}

// RateLimit is what the X-RateLimit-* headers of an answer say.
type RateLimit struct {
	// Limit is X-RateLimit-Limit.
	Limit int64

	// Remaining is X-RateLimit-Remaining.
	Remaining int64

	// ResetAt is when X-RateLimit-Reset says the window resets.
	ResetAt time.Time
}

// ResponseInfo is the raw side of an answer, filled by option.WithResponseInto. The root package aliases it as ResponseInfo.
type ResponseInfo struct {
	// StatusCode is the HTTP status of the answer.
	StatusCode int

	// Header is the answer's headers.
	Header http.Header

	// RequestID is the request id the API sent.
	RequestID string

	// Operation is the operation's id.
	Operation string

	// Replayed is true when the answer carried Idempotent-Replayed: true.
	Replayed bool

	// RateLimit is the parsed rate-limit headers, nil when none were sent.
	RateLimit *RateLimit

	// Body is the decoded bytes of the answer.
	Body []byte
}

// RequestConfig is the resolved configuration: what the options set, applied in order.
type RequestConfig struct {
	// Apply is the set of settings the options changed; the root package reads them.
	Settings map[string]any

	// Clock is the clock the SDK reads, the real one by default.
	Clock Clock

	// Trace is the client trace a call sends with, when one is set.
	Trace *httptrace.ClientTrace
}

// RequestOption is one option: a function applied to the configuration. Client-only options are refused on a call.
type RequestOption interface {
	// Apply changes the configuration; onCall is true when the option was given to a call.
	Apply(cfg *RequestConfig, onCall bool) error
}
