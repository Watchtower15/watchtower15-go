package watchtower15test

import (
	"context"
	"sync"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/breaker"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// Clock is the SDK's clock seam: every time it reads goes through Now and every wait through Sleep. Any value with these two methods is one.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// Sleep waits for d, or returns the context's error when the context ends first.
	Sleep(ctx context.Context, d time.Duration) error
}

// WithClock gives a client a clock of its own: every retry wait, rate-limit wait, scan poll, bucket and breaker time of the client, and of every Aggregator and
// wt15slog.Handler built on it, goes through the clock, so a test never waits. It is a client option: given to a call it is refused with a *watchtower15.ConfigError.
func WithClock(c Clock) option.RequestOption {
	return requestconfig.NewOption("watchtower15test.WithClock", true, func(cfg *requestconfig.RequestConfig) error {
		cfg.Clock = c
		return nil
	})
}

// ResetLogBreakers forgets every log stop and hold of the process: the log handler's breaker is per process and token, so a test that builds many clients on the same fake
// token calls it between them.
func ResetLogBreakers() { breaker.Process().Reset() }

// FakeClock is a Clock a test moves: Sleep records each wait, moves Now by it and returns at once.
type FakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

// NewFakeClock returns a clock reading start.
func NewFakeClock(start time.Time) *FakeClock { return &FakeClock{now: start} }

// Now returns the clock's time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Sleep records the wait, moves Now by it and returns at once, or returns the context's error when the context has ended.
func (c *FakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

// Advance moves the clock forward by d without recording a wait.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Sleeps returns the waits Sleep recorded, in order.
func (c *FakeClock) Sleeps() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}
