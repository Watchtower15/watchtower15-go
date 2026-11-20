package watchtower15

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func pageHandler(items map[string]string, next map[string]string, headers map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cursor := r.URL.Query().Get("cursor")
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		body := `{"data":[` + items[cursor] + `]`
		if n := next[cursor]; n != "" {
			body += `,"next_cursor":"` + n + `"`
		}
		_, _ = w.Write([]byte(body + `,"total":3}`))
	}
}

var threePages = map[string]string{"": `{"uuid":"s1"},{"uuid":"s2"}`, "c2": `{"uuid":"s3"}`, "c3": `{"uuid":"s4"}`}
var threeNext = map[string]string{"": "c2", "c2": "c3"}

// G5: …All over three pages, a spent rate limit with a reset close enough to wait for, and one too far.
func TestG5AllAndPacing(t *testing.T) {
	srv, rec := script(t, pageHandler(threePages, threeNext, nil))
	c, fc := testClient(t, srv.URL)
	var got []string
	for item, err := range c.Servers.ListAll(context.Background(), &ServersListParams{Limit: Int(2)}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, item.UUID)
	}
	if len(got) != 4 || got[0] != "s1" || got[1] != "s2" || got[2] != "s3" || got[3] != "s4" || rec.count() != 3 || len(fc.sleeps) != 0 {
		t.Fatalf("items %v after %d requests, sleeps %v", got, rec.count(), fc.sleeps)
	}
	// the cursor goes in the query of the next page and the caller's other parameters stay
	if rec.reqs[0].query != "limit=2" || rec.reqs[1].query != "cursor=c2&limit=2" || rec.reqs[2].query != "cursor=c3&limit=2" {
		t.Fatalf("queries %q %q %q", rec.reqs[0].query, rec.reqs[1].query, rec.reqs[2].query)
	}
	// a page by hand
	srv, _ = script(t, pageHandler(threePages, threeNext, nil))
	c, _ = testClient(t, srv.URL)
	p1, err := c.Servers.List(context.Background(), nil)
	if err != nil || len(p1.Data) != 2 || !p1.HasNextPage() || p1.NextCursor != "c2" || p1.Total == nil || *p1.Total != 3 || p1.Info.StatusCode != 200 {
		t.Fatalf("%+v %v", p1, err)
	}
	p2, err := p1.GetNextPage(context.Background())
	if err != nil || p2.Data[0].UUID != "s3" || !p2.HasNextPage() {
		t.Fatalf("%+v %v", p2, err)
	}
	p3, err := p2.GetNextPage(context.Background())
	if err != nil || p3.HasNextPage() {
		t.Fatalf("%+v %v", p3, err)
	}
	if _, err := p3.GetNextPage(context.Background()); !errors.Is(err, ErrNoNextPage) {
		t.Fatalf("after the last page: %v", err)
	}
	// Remaining 0 with a reset 2 s away: the wait is taken before the next page
	reset := strconv.FormatInt(time.Unix(1_800_000_000, 0).Add(2*time.Second).Unix(), 10)
	srv, _ = script(t, pageHandler(threePages, threeNext, map[string]string{"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}))
	c, fc = testClient(t, srv.URL)
	n := 0
	for _, err := range c.Servers.ListAll(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 4 || len(fc.sleeps) < 1 || fc.sleeps[0] != 2*time.Second {
		t.Fatalf("%d items, sleeps %v", n, fc.sleeps)
	}
	// 120 s away: the error is yielded without sending the next page
	reset = strconv.FormatInt(time.Unix(1_800_000_000, 0).Add(120*time.Second).Unix(), 10)
	srv, rec = script(t, pageHandler(threePages, threeNext, map[string]string{"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset, "X-Request-Id": "rq-1"}))
	c, fc = testClient(t, srv.URL)
	var seen []string
	var failure error
	for item, err := range c.Servers.ListAll(context.Background(), nil) {
		if err != nil {
			failure = err
			break
		}
		seen = append(seen, item.UUID)
	}
	var e *Error
	if !errors.Is(failure, ErrRateLimited) || !errors.As(failure, &e) || e.Code != "rate_limited" || e.RetryAfter != 120*time.Second || e.RequestID != "rq-1" || len(seen) != 2 || rec.count() != 1 || len(fc.sleeps) != 0 {
		t.Fatalf("%v seen %v after %d requests", failure, seen, rec.count())
	}
}

// G9: a page whose envelope carries meta types it.
func TestG9MetaPage(t *testing.T) {
	srv, _ := script(t, status(200, `{"data":[{"port":22}],"meta":{"server":{"uuid":"s-1"},"extra":true},"next_cursor":null}`))
	c, _ := testClient(t, srv.URL)
	page, err := c.Servers.Ports(context.Background(), "s-1", nil)
	if err != nil || len(page.Data) != 1 || page.Meta == nil || page.HasNextPage() {
		t.Fatalf("%+v %v", page, err)
	}
	if string(page.Meta.RawJSON()) != `{"server":{"uuid":"s-1"},"extra":true}` {
		t.Fatalf("meta %s", page.Meta.RawJSON())
	}
	srv, _ = script(t, status(200, `{"data":[],"meta":{"entity":{"uuid":"e-1","name":"web-1"}}}`))
	c, _ = testClient(t, srv.URL)
	alarms, err := c.Alarms.List(context.Background(), AlarmsListParams{})
	if err != nil || alarms.Meta == nil || string(alarms.Meta.RawJSON()) != `{"entity":{"uuid":"e-1","name":"web-1"}}` {
		t.Fatalf("%+v %v", alarms, err)
	}
	// no meta in the answer: nil
	srv, _ = script(t, status(200, `{"data":[]}`))
	c, _ = testClient(t, srv.URL)
	if p, err := c.Alarms.List(context.Background(), AlarmsListParams{}); err != nil || p.Meta != nil {
		t.Fatalf("%+v %v", p, err)
	}
}
