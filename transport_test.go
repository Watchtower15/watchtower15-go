package watchtower15

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func asConnectionError(t *testing.T, err error) *ConnectionError {
	t.Helper()
	var ce *ConnectionError
	if !errors.As(err, &ce) {
		t.Fatalf("want a *ConnectionError, got %T: %v", err, err)
	}
	if !errors.Is(err, ErrConnection) {
		t.Fatalf("errors.Is(err, ErrConnection) is false for %v", err)
	}
	return ce
}

func get(c *Client, url string, timeout time.Duration) (*transport.Result, error) {
	return c.core.attempt(context.Background(), &request{op: "test.get", method: http.MethodGet, url: url}, "", timeout)
}

// C7 (client side): the User-Agent a client sends carries the version, the framework and the application info, in that order.
func TestC7ClientUserAgent(t *testing.T) {
	c := mustClient(t, option.WithFramework("gin", "1.11.0"), option.WithAppInfo("acme-billing/2.1"))
	ua := c.UserAgent()
	if !strings.HasPrefix(ua, "watchtower15-go/"+Version+" go/") || !strings.HasSuffix(ua, " gin/1.11.0 acme-billing/2.1") {
		t.Fatalf("user agent %q", ua)
	}
	if plain := mustClient(t).UserAgent(); strings.Count(plain, " ") != 1 {
		t.Fatalf("a plain user agent has two tokens: %q", plain)
	}
}

// C8: every request sends the User-Agent, Accept: application/json and the credential given as the bearer, never another.
func TestC8Headers(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()
	c := mustClient(t, option.WithAPIKey(testKey()), option.WithMetricsToken(testMetricsToken), option.WithLogsToken(testLogsToken), option.WithAPIURL(srv.URL+"/v1"), option.WithIngestURL(srv.URL))
	for _, kind := range []string{credentials.KindAPIKey, credentials.KindMetricsToken, credentials.KindLogsToken} {
		bearer, err := c.core.credential(context.Background(), kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.core.attempt(context.Background(), &request{op: "test", method: http.MethodGet, url: srv.URL}, bearer, time.Second); err != nil {
			t.Fatal(err)
		}
		if got.Get("Authorization") != "Bearer "+bearer || got.Get("Accept") != "application/json" || got.Get("User-Agent") != c.UserAgent() {
			t.Errorf("%s: headers %v", kind, got)
		}
		for _, other := range []string{testKey(), testMetricsToken, testLogsToken} {
			if other != bearer && strings.Contains(got.Get("Authorization"), other) {
				t.Errorf("%s: another credential in the header", kind)
			}
		}
	}
}

// C9: the transport's cases: a timeout, a closed port, a redirect with the default and an injected client, an answer over 16 MiB, a gzip answer.
func TestC9Transport(t *testing.T) {
	c := mustClient(t)

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	start := time.Now()
	_, err := get(c, slow.URL, 500*time.Millisecond)
	ce := asConnectionError(t, err)
	if !ce.Sent || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("timeout: sent %v after %v", ce.Sent, time.Since(start))
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	_ = l.Close()
	_, err = get(c, closed, time.Second)
	if ce := asConnectionError(t, err); ce.Sent {
		t.Fatal("a closed port reported the request as sent")
	}

	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1); _, _ = w.Write([]byte("elsewhere")) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redirect.Close()
	follower := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	for name, cl := range map[string]*Client{"default": c, "injected": mustClient(t, option.WithHTTPClient(follower))} {
		res, err := get(cl, redirect.URL, time.Second)
		if err != nil || res.Status != http.StatusFound || res.Header.Get("Location") != target.URL {
			t.Fatalf("%s client: %v %v", name, res, err)
		}
	}
	if followed.Load() != 0 {
		t.Fatal("a redirect was followed")
	}
	if follower.CheckRedirect == nil {
		t.Fatal("the caller's client was changed")
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 17<<20))
	}))
	defer big.Close()
	_, err = get(c, big.URL, 10*time.Second)
	if ce := asConnectionError(t, err); !ce.TooLarge {
		t.Fatalf("a 17 MiB answer: %+v", ce)
	}

	zipped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(`{"data":"zipped"}`))
		_ = zw.Close()
	}))
	defer zipped.Close()
	res, err := get(c, zipped.URL, time.Second)
	if err != nil || string(res.Body) != `{"data":"zipped"}` {
		t.Fatalf("gzip: %v %v", res, err)
	}
}
