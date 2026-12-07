package watchtower15_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

const (
	svcKey         = "wt15ak_77db32f1ae8bff905ba26bea5c6ea364db4b6972a77cd6acdb3a8517ae0982fe2do6eY"
	svcMetricsTok  = "wt15ms_471bb0ad0f0290f0bbf53ea78d5b2d912b444275df299475d5a4019b7032abab"
	svcLogsToken   = "wt15ls_f4095b1db561c82621c0dd7ac3739623e331f12ee5d08d84400de1da6adb2d84"
	svcIngestHost  = "https://ingest.example.test"
	svcLinesPath   = "/api/log-sources/ingest"
	svcMetricsPath = "/api/metric-sources/ingest"
)

// ingestRecorder is an in-memory ingest endpoint recording what was pushed and in which order.
type ingestRecorder struct {
	mu     sync.Mutex
	order  []string
	lines  []string
	points []string
}

func (s *ingestRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	zr, _ := gzip.NewReader(bytes.NewReader(raw))
	plain, _ := io.ReadAll(zr)
	s.mu.Lock()
	defer s.mu.Unlock()
	body := `{"status":"success","data":{"accepted":true,"points":0,"lines":0,"batch_id":"b","rejected":{}}}`
	switch r.URL.Path {
	case svcLinesPath:
		var env struct {
			Lines []map[string]any `json:"lines"`
		}
		_ = json.Unmarshal(plain, &env)
		for _, l := range env.Lines {
			s.lines = append(s.lines, fmt.Sprint(l["message"]))
		}
		s.order = append(s.order, "logs")
	case svcMetricsPath:
		var env struct {
			Points []map[string]any `json:"points"`
		}
		_ = json.Unmarshal(plain, &env)
		for _, p := range env.Points {
			s.points = append(s.points, fmt.Sprint(p["metric"], "=", p["value"]))
		}
		s.order = append(s.order, "metrics")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// memListener is a net.Listener over net.Pipe, so a test server needs no socket and may run in a synctest bubble.
type memListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemListener() *memListener {
	return &memListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *memListener) dial(context.Context, string, string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// F1: the net/http services recipe under synctest: a request in flight, then the context cancelled.
func TestF1ServiceShutdownOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &ingestRecorder{}
		client, err := watchtower15.NewClient(option.WithAPIKey(svcKey), option.WithMetricsToken(svcMetricsTok), option.WithLogsToken(svcLogsToken), option.WithIngestURL(svcIngestHost),
			option.WithHTTPClient(&http.Client{Transport: rec}))
		if err != nil {
			t.Fatal(err)
		}
		ln := newMemListener()
		inFlight := make(chan struct{})
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serve(ctx, client, ln, func(w http.ResponseWriter, r *http.Request, logger *slog.Logger, agg *watchtower15.Aggregator) {
				logger.Info("handling", "path", r.URL.Path)
				close(inFlight)
				<-release
				logger.Info("finished", "path", r.URL.Path)
				agg.Increment("orders.shipped", 3)
				_, _ = w.Write([]byte("done"))
			})
		}()
		var body string
		var status int
		requestDone := make(chan struct{})
		go func() {
			defer close(requestDone)
			c := &http.Client{Transport: &http.Transport{DialContext: ln.dial}}
			resp, err := c.Get("http://service.test/order")
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			body, status = string(b), resp.StatusCode
		}()
		<-inFlight
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("serve returned with a request in flight: %v", err)
		default:
		}
		close(release)
		<-requestDone
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if status != 200 || body != "done" {
			t.Fatalf("the request in flight: %d %q", status, body)
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.lines) != 2 || !strings.HasPrefix(rec.lines[0], "handling") || !strings.HasPrefix(rec.lines[1], "finished") {
			t.Fatalf("lines %v", rec.lines)
		}
		joined := strings.Join(rec.points, " ")
		if !strings.Contains(joined, "orders.shipped=3") || !strings.Contains(joined, "http.requests=1") || !strings.Contains(joined, "app.heartbeat=1") {
			t.Fatalf("points %v", rec.points)
		}
		if len(rec.order) != 2 || rec.order[0] != "logs" || rec.order[1] != "metrics" {
			t.Fatalf("shutdown order %v: the log handler closes before the aggregator", rec.order)
		}
	})
}
