package watchtower15

import (
	"context"
	"time"
)

// WaitOptions bounds Scans.WaitUntilFinished.
type WaitOptions struct {
	// Timeout is how long to wait; absent means 120 seconds.
	Timeout Opt[time.Duration]

	// Poll is the time between polls; absent means 5 seconds.
	Poll Opt[time.Duration]
}

// WaitUntilFinished polls a scan until its status is neither queued nor running.
func (s *ScansService) WaitUntilFinished(ctx context.Context, scanUUID string, o *WaitOptions) (*ScansView, error) {
	panic("not implemented")
}
