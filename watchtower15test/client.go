// Package watchtower15test is for tests of code that uses the WatchTower15 client: a client on a fake transport that records every request and answers from what the test
// queued, so nothing leaves the process; recorders for the metric calls an application makes; and a clock a test moves, so no test waits.
package watchtower15test

import (
	"net/http"
	"testing"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// The placeholder credentials of a test client: well formed, and good for nothing.
const (
	placeholderKey     = "wt15ak_77db32f1ae8bff905ba26bea5c6ea364db4b6972a77cd6acdb3a8517ae0982fe2do6eY"
	placeholderMetrics = "wt15ms_471bb0ad0f0290f0bbf53ea78d5b2d912b444275df299475d5a4019b7032abab"
	placeholderLogs    = "wt15ls_f4095b1db561c82621c0dd7ac3739623e331f12ee5d08d84400de1da6adb2d84"
)

// NewClient returns a client with placeholder credentials, the default URLs and a fake transport, and the Recorder that is that transport: every request is recorded
// (Authorization masked, bodies gunzipped) and answered from the queue; an ingest push with nothing queued gets the synthetic 200 the endpoint gives, so an Aggregator or a
// wt15slog.Handler built on the client pushes into the Recorder; any other call with nothing queued fails the test with t.Errorf, naming the operation, and returns an error.
// Options given after the placeholders replace them, option.WithHTTPClient excepted: the transport is the recorder's.
func NewClient(t testing.TB, opts ...option.RequestOption) (*watchtower15.Client, *Recorder) {
	t.Helper()
	rec := &Recorder{t: t, queue: map[string][]queued{}}
	all := append([]option.RequestOption{
		option.WithAPIKey(placeholderKey), option.WithMetricsToken(placeholderMetrics), option.WithLogsToken(placeholderLogs),
	}, opts...)
	all = append(all, option.WithHTTPClient(&http.Client{Transport: rec}))
	client, err := watchtower15.NewClient(all...)
	if err != nil {
		t.Fatalf("watchtower15test: the client does not build: %v", err)
	}
	return client, rec
}
