// Package transport sends one HTTP request and reads its answer. It deals in bytes and plain errors: the root package builds the SDK's own error types from them.
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"
)

// MaxBody is the largest answer read: 16 MiB.
const MaxBody = 16 << 20

// ErrTooLarge is the cause of an Error whose answer went over MaxBody.
var ErrTooLarge = errors.New("the answer is larger than 16 MiB")

// Result is an answer that was read whole.
type Result struct {
	// Status is the HTTP status.
	Status int

	// Header is the answer's headers.
	Header http.Header

	// Body is the answer's decoded bytes.
	Body []byte
}

// Error is a failure to get an answer: the connection, the timeout, a body that is too large.
type Error struct {
	// Err is the cause.
	Err error

	// Sent is true when the request was written to the connection, so the server may have acted on it.
	Sent bool

	// TooLarge is true when the answer went over MaxBody.
	TooLarge bool
}

// Error returns the cause's message.
func (e *Error) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// NewClient returns the client the SDK sends with: the caller's, copied, or its own. A redirect is never followed, with either: the 3xx is the answer, so a
// credential never follows it to another host.
func NewClient(injected *http.Client, connect time.Duration) *http.Client {
	if injected != nil {
		c := *injected
		c.CheckRedirect = noRedirect
		return &c
	}
	var t *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		t = base.Clone()
	} else {
		t = &http.Transport{}
	}
	t.DialContext = (&net.Dialer{Timeout: connect, KeepAlive: 30 * time.Second}).DialContext
	t.TLSHandshakeTimeout = connect
	return &http.Client{Transport: t, CheckRedirect: noRedirect}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Do sends the request once, with a deadline of timeout for the whole attempt inside the caller's ctx, and reads the answer, at most MaxBody bytes.
func Do(ctx context.Context, c *http.Client, method, url string, header http.Header, body []byte, timeout time.Duration) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var sent atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { sent.Store(true) }})
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, &Error{Err: err}
	}
	// net/http would send a request that carries an Idempotency-Key again by itself, on a reused connection the server closed; the SDK's own retries are the only ones, so a
	// body cannot be replayed: it has no GetBody.
	req.GetBody = nil
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, &Error{Err: err, Sent: sent.Load()}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, &Error{Err: fmt.Errorf("reading the answer: %w", err), Sent: true}
	}
	if len(data) > MaxBody {
		return nil, &Error{Err: ErrTooLarge, Sent: true, TooLarge: true}
	}
	return &Result{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}
