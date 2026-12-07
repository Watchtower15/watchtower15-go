package watchtower15

import (
	"context"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

// WaitOptions bounds Scans.WaitUntilFinished. A nil *WaitOptions, and an absent field, take the defaults.
type WaitOptions struct {
	// Timeout is how long to wait in all; absent means 120 seconds, and a negative one is refused.
	Timeout Opt[time.Duration]

	// Poll is the time between polls; absent means 5 seconds, and one under a second is refused.
	Poll Opt[time.Duration]
}

const (
	waitTimeout = 120 * time.Second
	waitPoll    = 5 * time.Second
)

// WaitUntilFinished polls a scan until its status is neither queued nor running and returns it. Past the timeout it returns an *Error of kind ErrWaiterTimeout
// carrying the last poll's status, request id and scan. A Poll under a second or a negative Timeout is a *ConfigError, returned before the first poll.
func (s *ScansService) WaitUntilFinished(ctx context.Context, scanUUID string, o *WaitOptions) (*ScansView, error) {
	timeout, poll := waitTimeout, waitPoll
	if o != nil {
		if v, ok := o.Timeout.Value(); ok {
			timeout = v
		}
		if v, ok := o.Poll.Value(); ok {
			poll = v
		}
	}
	if poll < time.Second {
		return nil, configError("", "", "the poll interval must be at least 1 second")
	}
	if timeout < 0 {
		return nil, configError("", "", "the timeout must not be negative")
	}
	clock := s.r.core.clock
	deadline := clock.Now().Add(timeout)
	for {
		var info ResponseInfo
		scan, err := s.View(ctx, scanUUID, nil, option.WithResponseInto(&info))
		if err != nil {
			return nil, err
		}
		if scan.Status != "queued" && scan.Status != "running" {
			return scan, nil
		}
		if clock.Now().Add(poll).After(deadline) {
			return nil, &Error{
				StatusCode: info.StatusCode, Code: "waiter_timeout", RequestID: info.RequestID, Operation: "public.scans.view", Header: info.Header, Scan: scan, kind: "waiter_timeout",
				msg: "watchtower15: the scan " + scanUUID + " was still " + scan.Status + " after " + timeout.String(),
			}
		}
		if err := clock.Sleep(ctx, poll); err != nil {
			return nil, err
		}
	}
}
