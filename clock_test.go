package watchtower15

import (
	"context"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// stepClock is the tests' clock: Now is whatever the test set, and a Sleep is recorded, moves Now by the wait and returns at once.
type stepClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (c *stepClock) Now() time.Time { return c.now }

func (c *stepClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	return nil
}

// withClock is the client option the tests use to replace the clock.
func withClock(c requestconfig.Clock) option.RequestOption {
	return requestconfig.NewOption("withClock", true, func(cfg *requestconfig.RequestConfig) error {
		cfg.Clock = c
		return nil
	})
}
