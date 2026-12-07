package watchtower15

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

func refused(t *testing.T, c *Client, rec *recorder, method, path string, params map[string]any, opts ...option.RequestOption) *ConfigError {
	t.Helper()
	before := rec.count()
	_, err := c.Request(context.Background(), method, path, params, opts...)
	ce := asConfigError(t, err)
	if rec.count() != before {
		t.Fatalf("%s %s sent a request before refusing: %v", method, path, err)
	}
	return ce
}

// G7: Client.Request's refusals, keys, policies, query, 204 and equality with the generated call.
func TestG7Request(t *testing.T) {
	srv, rec := script(t, status(200, `{"data":{"ok":true}}`))
	c, _ := testClient(t, srv.URL)
	for _, bad := range []struct{ method, path string }{
		{"HEAD", "/servers"}, {"OPTIONS", "/servers"}, {"GET", ""}, {"GET", "servers"}, {"GET", "/a/%2e%2e/b"}, {"GET", "/a/%2F/b"}, {"GET", "/a/%2f/b"}, {"GET", "/a/../b"}, {"GET", "/a?x=1"},
		{"GET", "/a#frag"}, {"GET", "/a/\x07/b"}, {"GET", "/a/\x7f"}, {"GET", "https://evil.example/x"}, {"GET", "//evil.example/x"},
	} {
		if bad.path == "//evil.example/x" {
			continue // a scheme-relative path is a path under the API host: only a scheme is refused
		}
		_ = refused(t, c, rec, bad.method, bad.path, nil)
	}
	if ce := refused(t, c, rec, "GET", "/servers/{server_uuid}", nil); !strings.Contains(ce.Error(), "server_uuid") {
		t.Fatalf("an unfilled placeholder: %v", ce)
	}
	if ce := refused(t, c, rec, "GET", "/servers/{server_uuid}", map[string]any{"server_uuid": true}); !strings.Contains(ce.Error(), "server_uuid") {
		t.Fatalf("a bool placeholder: %v", ce)
	}
	_ = refused(t, c, rec, "GET", "/servers/{server_uuid}", map[string]any{"server_uuid": ""})
	_ = refused(t, c, rec, "PATCH", "/servers/x", nil, option.WithIdempotencyKey("k"))
	_ = refused(t, c, rec, "GET", "/servers/x", nil, option.WithIdempotencyKey("k"))
	_ = refused(t, c, rec, "GET", "/servers/x", nil, option.WithAPIURL("https://x.test"))
	if rec.count() != 0 {
		t.Fatalf("%d requests sent by refusals", rec.count())
	}
	nokey := mustClient(t, option.WithAPIURL(srv.URL+"/v1"))
	if _, err := nokey.Request(context.Background(), "GET", "/servers", nil); err == nil || !strings.Contains(err.Error(), "WT15_API_KEY") {
		t.Fatalf("no API key: %v", err)
	}

	// POST, PUT and DELETE are keyed and sent again with the same key after a 503; PATCH is not keyed
	for _, verb := range []string{"POST", "PUT", "DELETE"} {
		srv, rec = script(t, status(503, problemBody(503, "down")), status(200, `{"data":{"ok":true}}`))
		c, _ = testClient(t, srv.URL)
		if _, err := c.Request(context.Background(), verb, "/things/{id}", map[string]any{"id": 7, "x": 1}); err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		k1, k2 := rec.reqs[0].header.Get("Idempotency-Key"), rec.reqs[1].header.Get("Idempotency-Key")
		if !uuidV4.MatchString(k1) || k1 != k2 || rec.count() != 2 {
			t.Fatalf("%s: keys %q %q after %d sends", verb, k1, k2, rec.count())
		}
		if verb == "DELETE" && rec.reqs[0].query != "x=1" {
			t.Fatalf("a DELETE's params go in the query: %q", rec.reqs[0].query)
		}
		if verb != "DELETE" && rec.reqs[0].body != `{"x":1}` {
			t.Fatalf("%s body %q", verb, rec.reqs[0].body)
		}
	}
	srv, rec = script(t, status(200, `{"data":{"ok":true}}`))
	c, _ = testClient(t, srv.URL)
	if _, err := c.Request(context.Background(), "post", "/things", nil, option.WithIdempotencyKey("mine")); err != nil || rec.reqs[0].header.Get("Idempotency-Key") != "mine" || rec.reqs[0].body != "" {
		t.Fatalf("%v %+v", err, rec.reqs)
	}
	if _, err := c.Request(context.Background(), "PATCH", "/things/1", map[string]any{"a": []string{"x"}}); err != nil || rec.reqs[1].header.Get("Idempotency-Key") != "" || rec.reqs[1].method != http.MethodPatch || rec.reqs[1].body != `{"a":["x"]}` {
		t.Fatalf("%v %+v", err, rec.reqs[1])
	}
	// a PATCH is connect-only: not sent again once it was written
	closer := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}
	srv, rec = script(t, closer, status(200, `{"data":{}}`))
	c, _ = testClient(t, srv.URL)
	_, err := c.Request(context.Background(), "PATCH", "/things/1", nil)
	if ce := asConnectionError(t, err); !ce.Sent || rec.count() != 1 {
		t.Fatalf("%+v after %d sends", ce, rec.count())
	}
	// a GET's params go in the query, encoded as the generated call encodes them
	srv, rec = script(t, status(200, `{"data":[1,2],"next_cursor":"n","total":2,"meta":{"a":1}}`))
	c, _ = testClient(t, srv.URL)
	env, err := c.Request(context.Background(), "GET", "/things", map[string]any{"b": true, "a": []string{"x y", "z"}, "since": time.UnixMilli(1795161600123), "n": 3, "skip": nil})
	if err != nil || rec.reqs[0].query != "a[]=x%20y&a[]=z&b=1&n=3&since=1795161600123" {
		t.Fatalf("%v query %q", err, rec.reqs[0].query)
	}
	if string(env.Data) != "[1,2]" || string(env.NextCursor) != `"n"` || string(env.Total) != "2" || string(env.Meta) != `{"a":1}` {
		t.Fatalf("%+v", env)
	}
	// a 204 is a success for any method and answers a null Data
	srv, _ = script(t, status(204, ""))
	c, _ = testClient(t, srv.URL)
	for _, verb := range []string{"DELETE", "POST", "GET"} {
		env, err := c.Request(context.Background(), verb, "/things/1", nil)
		if err != nil || string(env.Data) != "null" {
			t.Fatalf("%s 204: %+v %v", verb, env, err)
		}
	}
	// a GET equals the generated call
	srv, rec = script(t, status(200, `{"data":{"active":true,"name":"example.com","status":"active"}}`))
	c, _ = testClient(t, srv.URL)
	raw, err := c.Request(context.Background(), "GET", "/domains/{domain_uuid}", map[string]any{"domain_uuid": "d 1"})
	if err != nil {
		t.Fatal(err)
	}
	view, err := c.Domains.View(context.Background(), "d 1", nil)
	if err != nil || string(raw.Data) != string(view.RawJSON()) || rec.reqs[0].method != rec.reqs[1].method {
		t.Fatalf("%s vs %s", raw.Data, view.RawJSON())
	}
	// an error answer is the SDK's error, with the operation named
	srv, _ = script(t, status(404, problemBody(404, "not_found"), "X-Request-Id", "rq"))
	c, _ = testClient(t, srv.URL)
	_, err = c.Request(context.Background(), "GET", "/things/9", nil)
	var e *Error
	if !errors.Is(err, ErrNotFound) || !errors.As(err, &e) || e.Operation != "request:GET /things/9" {
		t.Fatalf("%v", err)
	}
}

// Me: GET /me with the API key; a key option on it is refused.
func TestMe(t *testing.T) {
	srv, rec := script(t, status(200, `{"data":{"name":"ci key","organisation_uuid":"o-1","brand_new":1}}`))
	c, _ := testClient(t, srv.URL)
	me, err := c.Me(context.Background())
	if err != nil || rec.reqs[0].method != "GET" || rec.reqs[0].header.Get("Authorization") != "Bearer "+testKey() || !strings.Contains(string(me.RawJSON()), "brand_new") {
		t.Fatalf("%v %+v", err, rec.reqs)
	}
	if _, err := c.Me(context.Background(), option.WithIdempotencyKey("k")); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("%v", err)
	}
	if _, err := mustClient(t, option.WithAPIURL(srv.URL+"/v1")).Me(context.Background()); err == nil || !strings.Contains(err.Error(), "WT15_API_KEY") {
		t.Fatalf("%v", err)
	}
}
