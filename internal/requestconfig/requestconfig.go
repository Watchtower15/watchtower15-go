// Package requestconfig holds the resolved configuration of a client or of a call, and the types that both the root package and
// package option name, so that option never imports the root (D2).
package requestconfig

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Clock is the SDK's clock seam: every time it reads goes through Now and every wait through Sleep (D33).
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// Sleep waits for d, or returns the context's error when the context ends first.
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RealClock returns the clock that reads time.Now and waits on a time.Timer.
func RealClock() Clock { return realClock{} }

type operationKey struct{}

// WithOperation returns a context that carries the id of the operation being sent, which a test transport reads to tell the calls apart.
func WithOperation(ctx context.Context, op string) context.Context {
	return context.WithValue(ctx, operationKey{}, op)
}

// OperationFrom reads the operation id a request's context carries, "" when it has none.
func OperationFrom(ctx context.Context) string {
	op, _ := ctx.Value(operationKey{}).(string)
	return op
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

// RequestConfig is the resolved configuration: what the options set, applied in order. A zero field was not given.
type RequestConfig struct {
	// APIKey, MetricsToken and LogsToken are the credentials as given, untrimmed and unchecked until a client is built.
	APIKey       string
	MetricsToken string
	LogsToken    string

	// MetricsTokenFunc resolves the metric source token when a push is sent.
	MetricsTokenFunc func(context.Context) (string, error)

	// APIURL and IngestURL are the base URLs as given.
	APIURL    string
	IngestURL string

	// RequestTimeout is the time one attempt may take; ConnectTimeout the time to connect.
	RequestTimeout time.Duration
	ConnectTimeout time.Duration

	// MaxRetries is the number of retries after the first attempt; MaxRetriesSet tells it was given (a zero is a value).
	MaxRetries    int
	MaxRetriesSet bool

	// HTTPClient is the caller's client, copied when the client is built.
	HTTPClient *http.Client

	// Logger receives the SDK's own records.
	Logger *slog.Logger

	// AppInfo is the application's name/version for the User-Agent.
	AppInfo string

	// Framework and FrameworkVersion name an integration for the User-Agent.
	Framework        string
	FrameworkVersion string

	// Clock replaces the real clock.
	Clock Clock

	// IdempotencyKey is a call's own key.
	IdempotencyKey string

	// ResponseInto receives the raw side of the call's answer.
	ResponseInto *ResponseInfo

	// MaxRetryWait is the longest wait before a retry that a call takes: a longer one is not taken and the answer returns at once; zero means the default (60 seconds).
	MaxRetryWait time.Duration

	// RequestTimeoutSet and ConnectTimeoutSet tell the timeouts were given.
	RequestTimeoutSet bool
	ConnectTimeoutSet bool
}

// RequestOption is one option of a client or of a call: a name, whether only a client takes it, and what it changes.
type RequestOption struct {
	name       string
	clientOnly bool
	apply      func(*RequestConfig) error
}

// NewOption makes an option; the root and option packages are its only callers.
func NewOption(name string, clientOnly bool, apply func(*RequestConfig) error) RequestOption {
	return RequestOption{name: name, clientOnly: clientOnly, apply: apply}
}

// Name is the option's function name, as the errors name it.
func (o RequestOption) Name() string { return o.name }

// ClientOnly reports whether a call refuses the option.
func (o RequestOption) ClientOnly() bool { return o.clientOnly }

// Apply changes the configuration.
func (o RequestOption) Apply(cfg *RequestConfig) error {
	if o.apply == nil {
		return nil
	}
	return o.apply(cfg)
}
