package watchtower15

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func scan(statusText string) http.HandlerFunc {
	return status(200, `{"data":{"uuid":"sc-1","domain_uuid":"d-1","scan_type":"dns","status":"`+statusText+`"}}`, "X-Request-Id", "poll-"+statusText)
}

// G8: queued, running, succeeded; and a timeout.
func TestG8WaitUntilFinished(t *testing.T) {
	srv, rec := script(t, scan("queued"), scan("running"), scan("succeeded"))
	c, fc := testClient(t, srv.URL)
	got, err := c.Scans.WaitUntilFinished(context.Background(), "sc-1", nil)
	if err != nil || got.Status != "succeeded" || rec.count() != 3 || len(fc.sleeps) != 2 || fc.sleeps[0] != 5*time.Second {
		t.Fatalf("%+v %v after %d polls, sleeps %v", got, err, rec.count(), fc.sleeps)
	}
	srv, rec = script(t, scan("running"))
	c, _ = testClient(t, srv.URL)
	_, err = c.Scans.WaitUntilFinished(context.Background(), "sc-1", &WaitOptions{Timeout: Some(12 * time.Second), Poll: Some(5 * time.Second)})
	var e *Error
	if !errors.Is(err, ErrWaiterTimeout) || !errors.As(err, &e) || e.Scan == nil || e.Scan.Status != "running" || e.RequestID != "poll-running" || e.StatusCode != 200 || rec.count() != 3 {
		t.Fatalf("%v after %d polls", err, rec.count())
	}
	// a failure of a poll is returned as it is
	srv, _ = script(t, status(404, problemBody(404, "not_found")))
	c, _ = testClient(t, srv.URL)
	if _, err := c.Scans.WaitUntilFinished(context.Background(), "gone", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// G11: bad options are refused before the first poll; the defaults are 120 s and 5 s.
func TestG11WaitOptions(t *testing.T) {
	srv, rec := script(t, scan("running"))
	c, fc := testClient(t, srv.URL)
	for _, o := range []*WaitOptions{{Poll: Some(time.Duration(0))}, {Poll: Some(999 * time.Millisecond)}, {Timeout: Some(-time.Second)}} {
		if _, err := c.Scans.WaitUntilFinished(context.Background(), "sc-1", o); !errors.Is(err, ErrConfiguration) {
			t.Fatalf("%+v: %v", o, err)
		}
	}
	if rec.count() != 0 {
		t.Fatalf("%d polls before a refusal", rec.count())
	}
	_, err := c.Scans.WaitUntilFinished(context.Background(), "sc-1", nil)
	if !errors.Is(err, ErrWaiterTimeout) || rec.count() != 25 || len(fc.sleeps) != 24 || fc.sleeps[0] != 5*time.Second {
		t.Fatalf("%v after %d polls, %d sleeps", err, rec.count(), len(fc.sleeps))
	}
	// a zero timeout polls once
	srv, rec = script(t, scan("queued"))
	c, _ = testClient(t, srv.URL)
	if _, err := c.Scans.WaitUntilFinished(context.Background(), "sc-1", &WaitOptions{Timeout: Some(time.Duration(0))}); !errors.Is(err, ErrWaiterTimeout) || rec.count() != 1 {
		t.Fatalf("%v after %d polls", err, rec.count())
	}
}
