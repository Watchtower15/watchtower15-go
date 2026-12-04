package watchtower15

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// pageHandler answers a page list (WT15-API-00031 D8): the page asked for by `page` (1 when none), with current_page, per_page and last_page.
func pageHandler(items map[string]string, last int, headers map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		_, _ = w.Write([]byte(`{"data":[` + items[page] + `],"current_page":` + page + `,"per_page":2,"last_page":` + strconv.Itoa(last) + `,"total":4}`))
	}
}

// cursorHandler answers a time list: the page asked for by `cursor`, with next_cursor until the last.
func cursorHandler(items map[string]string, next map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cursor := r.URL.Query().Get("cursor")
		body := `{"data":[` + items[cursor] + `]`
		if n := next[cursor]; n != "" {
			body += `,"next_cursor":"` + n + `"`
		} else {
			body += `,"next_cursor":null`
		}
		_, _ = w.Write([]byte(body + `,"meta":{}}`))
	}
}

var threePages = map[string]string{"1": `{"uuid":"s1"},{"uuid":"s2"}`, "2": `{"uuid":"s3"}`, "3": `{"uuid":"s4"}`}

// G5: …All over the three pages of a page list, followed by page to last_page; a spent rate limit with a reset close enough to wait for, and one too far.
func TestG5AllAndPacing(t *testing.T) {
	srv, rec := script(t, pageHandler(threePages, 3, nil))
	c, fc := testClient(t, srv.URL)
	var got []string
	for item, err := range c.Servers.ListAll(context.Background(), &ServersListParams{PerPage: Int(2)}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, item.UUID)
	}
	if len(got) != 4 || got[0] != "s1" || got[1] != "s2" || got[2] != "s3" || got[3] != "s4" || rec.count() != 3 || len(fc.sleeps) != 0 {
		t.Fatalf("items %v after %d requests, sleeps %v", got, rec.count(), fc.sleeps)
	}
	// the next page's number goes in the query, the caller's other parameters stay, and no cursor is sent
	if rec.reqs[0].query != "per_page=2" || rec.reqs[1].query != "page=2&per_page=2" || rec.reqs[2].query != "page=3&per_page=2" {
		t.Fatalf("queries %q %q %q", rec.reqs[0].query, rec.reqs[1].query, rec.reqs[2].query)
	}
	// a page by hand
	srv, _ = script(t, pageHandler(threePages, 3, nil))
	c, _ = testClient(t, srv.URL)
	p1, err := c.Servers.List(context.Background(), nil)
	if err != nil || len(p1.Data) != 2 || !p1.HasNextPage() || p1.NextCursor != "" || p1.CurrentPage == nil || *p1.CurrentPage != 1 || p1.PerPage == nil || *p1.PerPage != 2 ||
		p1.LastPage == nil || *p1.LastPage != 3 || p1.Total == nil || *p1.Total != 4 || p1.Info.StatusCode != 200 {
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
	srv, _ = script(t, pageHandler(threePages, 3, map[string]string{"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}))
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
	srv, rec = script(t, pageHandler(threePages, 3, map[string]string{"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset, "X-Request-Id": "rq-1"}))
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

// G5: a time list (log search) is followed by its cursor, sent back as cursor with the caller's other parameters; its page fields stay nil.
func TestG5TimeListByCursor(t *testing.T) {
	lines := map[string]string{"": `{"message":"l1","source":{},"time_source":"agent"},{"message":"l2","source":{},"time_source":"agent"}`, "c2": `{"message":"l3","source":{},"time_source":"agent"}`}
	srv, rec := script(t, cursorHandler(lines, map[string]string{"": "c2"}))
	c, _ := testClient(t, srv.URL)
	var got []string
	for item, err := range c.Logs.SearchAll(context.Background(), &LogsSearchParams{Limit: Int(2), Period: Some("1h")}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, item.Message)
	}
	if len(got) != 3 || got[0] != "l1" || got[2] != "l3" || rec.count() != 2 {
		t.Fatalf("lines %v after %d requests", got, rec.count())
	}
	if rec.reqs[0].query != "limit=2&period=1h" || rec.reqs[1].query != "cursor=c2&limit=2&period=1h" {
		t.Fatalf("queries %q %q", rec.reqs[0].query, rec.reqs[1].query)
	}
	srv, _ = script(t, cursorHandler(lines, map[string]string{"": "c2"}))
	c, _ = testClient(t, srv.URL)
	p1, err := c.Logs.Search(context.Background(), &LogsSearchParams{Period: Some("1h")})
	if err != nil || p1.NextCursor != "c2" || p1.CurrentPage != nil || p1.LastPage != nil || !p1.HasNextPage() {
		t.Fatalf("%+v %v", p1, err)
	}
	p2, err := p1.GetNextPage(context.Background())
	if err != nil || p2.HasNextPage() || len(p2.Data) != 1 {
		t.Fatalf("%+v %v", p2, err)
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
