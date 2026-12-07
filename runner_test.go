package watchtower15

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/query"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func thingBody(extra string) string { return `{"data":{"id":"t-1"` + extra + `}}` }

func encodedQuery(t *testing.T, params any) string {
	t.Helper()
	pairs, err := queryPairs(params)
	if err != nil {
		t.Fatal(err)
	}
	return query.Encode(pairs)
}

// G1: a generated View with nil params, the query encoding, the path encoding.
func TestG1GeneratedCallAndEncoding(t *testing.T) {
	srv, rec := script(t, status(200, `{"data":{"active":true,"hostname":"example.com","brand_new_field":{"x":1}}}`))
	c, _ := testClient(t, srv.URL)
	view, err := c.Domains.View(context.Background(), "dom-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := rec.reqs[0]
	if r.method != "GET" || r.body != "" || r.header.Get("Authorization") != "Bearer "+testKey() || r.header.Get("Idempotency-Key") != "" {
		t.Fatalf("request: %+v", r)
	}
	if !view.Active || string(view.RawJSON()) != `{"active":true,"hostname":"example.com","brand_new_field":{"x":1}}` {
		t.Fatalf("model: %+v raw %s", view, view.RawJSON())
	}

	// the query: keys sorted, a list as name[]=v, booleans 1 and 0, strings as rawurlencode does
	p := &ServersListParams{Search: String("a b+c"), Connectivity: Some([]Connectivity{ConnectivityConnected, ConnectivityDelayed}), IncludeTotal: Bool(true), Limit: Int(50)}
	want := "connectivity[]=connected&connectivity[]=delayed&include_total=1&limit=50&search=a%20b%2Bc"
	if got := encodedQuery(t, p); got != want {
		t.Fatalf("query %q, want %q", got, want)
	}
	p.IncludeTotal = Bool(false)
	if got := encodedQuery(t, p); !strings.Contains(got, "include_total=0") {
		t.Fatalf("false: %q", got)
	}
	if got := encodedQuery(t, &ServersListParams{}); got != "" {
		t.Fatalf("an empty Params: %q", got)
	}
	var nilParams *ServersListParams
	if got := encodedQuery(t, nilParams); got != "" || encodedQuery(t, nil) != "" {
		t.Fatalf("nil params: %q", got)
	}
	since := time.Date(2026, 11, 20, 8, 0, 0, 123_000_000, time.UTC)
	got := encodedQuery(t, &testQueryParams{Since: Some(Instant{Time: since}), Tags: Some([]string{"x", "y z"}), Count: Int(-3), Ratio: Float(0.5), Flag: Bool(false), Name: Some("é")})
	if want := "count=-3&flag=0&name=%C3%A9&ratio=0.5&since=1795161600123&tags[]=x&tags[]=y%20z"; got != want {
		t.Fatalf("query %q, want %q", got, want)
	}
	// every byte outside the unreserved set is percent-encoded in upper case; a path value likewise, a space never a plus
	if query.Escape("a b+c/d~e_f-g.h") != "a%20b%2Bc%2Fd~e_f-g.h" {
		t.Fatalf("escape: %q", query.Escape("a b+c/d~e_f-g.h"))
	}
	path, err := expand("/domains/{domain_uuid}/scans/{scan_type}", []string{"domain_uuid", "scan_type"}, []string{"d-1", "a b"})
	if err != nil || path != "/domains/d-1/scans/a%20b" {
		t.Fatalf("path %q %v", path, err)
	}
	if _, err := expand("/x/{a}", []string{"a"}, []string{""}); err == nil {
		t.Fatal("an empty path value accepted")
	}
	if _, err := expand("/x/{a}", []string{"a"}, nil); err == nil {
		t.Fatal("a missing path value accepted")
	}
}

// G3: an Instant reads epoch milliseconds, null, and writes the same integer back.
func TestG3Instant(t *testing.T) {
	var v struct {
		At   Instant  `json:"at"`
		Next *Instant `json:"next"`
		Zero Instant  `json:"zero"`
	}
	if err := json.Unmarshal([]byte(`{"at":1795161600123,"next":null,"zero":null}`), &v); err != nil {
		t.Fatal(err)
	}
	if !v.At.Equal(time.Date(2026, 11, 20, 8, 0, 0, 123_000_000, time.UTC)) || v.At.Location() != time.UTC || v.Next != nil || !v.Zero.IsZero() {
		t.Fatalf("%+v", v)
	}
	out, err := json.Marshal(v.At)
	if err != nil || string(out) != "1795161600123" {
		t.Fatalf("marshalled %s %v", out, err)
	}
	if err := json.Unmarshal([]byte(`"2026-01-01"`), &v.At); err == nil {
		t.Fatal("a string was read as an instant")
	}
}

// G4: the three states of an Opt in a body and in a query.
func TestG4Opt(t *testing.T) {
	type body struct {
		A Opt[int64]  `json:"a,omitzero"`
		B Opt[int64]  `json:"b,omitzero"`
		C Opt[int64]  `json:"c,omitzero"`
		D Opt[string] `json:"d,omitzero"`
	}
	b, err := json.Marshal(body{B: Null[int64](), C: Int(0), D: String("")})
	if err != nil || string(b) != `{"b":null,"c":0,"d":""}` {
		t.Fatalf("%s %v", b, err)
	}
	var back body
	if err := json.Unmarshal([]byte(`{"a":null,"c":7}`), &back); err != nil || !back.A.IsNull() || back.B.IsZero() == false {
		t.Fatalf("%+v %v", back, err)
	}
	if v, ok := back.C.Value(); !ok || v != 7 {
		t.Fatalf("%+v", back)
	}
	if got := encodedQuery(t, &testQueryParams{Name: Null[string](), Count: Opt[int64]{}}); got != "" {
		t.Fatalf("absent and null in a query: %q", got)
	}
	// through the test-only PUT: a required false is sent, a null inside, a nil required list as []
	srv, rec := script(t, status(200, thingBody("")))
	c, _ := testClient(t, srv.URL)
	svc := &testService{r: &runner{core: c.core}}
	if _, err := svc.Replace(context.Background(), "t-1", testWriteParams{Active: false, Storage: Some(testWriteParamsStorage{CeilingGib: Null[int64]()})}); err != nil {
		t.Fatal(err)
	}
	if rec.reqs[0].body != `{"active":false,"storage":{"ceiling_gib":null},"tag_uuids":[]}` || rec.reqs[0].method != "PUT" || rec.reqs[0].header.Get("Content-Type") != "application/json" {
		t.Fatalf("%+v", rec.reqs[0])
	}
	if _, err := svc.Replace(context.Background(), "t-1", testWriteParams{Active: true, TagUUIDs: []string{"a"}}); err != nil {
		t.Fatal(err)
	}
	if rec.reqs[1].body != `{"active":true,"tag_uuids":["a"]}` {
		t.Fatalf("%s", rec.reqs[1].body)
	}
}

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// G6: write keys and policies on the test-only rows.
func TestG6WriteKeys(t *testing.T) {
	srv, rec := script(t, status(503, problemBody(503, "down")), status(201, thingBody("")))
	c, _ := testClient(t, srv.URL)
	svc := &testService{r: &runner{core: c.core}}
	if _, err := svc.Create(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	k1, k2 := rec.reqs[0].header.Get("Idempotency-Key"), rec.reqs[1].header.Get("Idempotency-Key")
	if !uuidV4.MatchString(k1) || k1 != k2 || rec.reqs[0].body != "{}" || rec.reqs[1].body != "{}" {
		t.Fatalf("keys %q %q body %q", k1, k2, rec.reqs[0].body)
	}
	srv, rec = script(t, status(201, thingBody("")))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	if _, err := svc.Create(context.Background(), &testCreateParams{Name: String("n")}, option.WithIdempotencyKey("mine-1")); err != nil {
		t.Fatal(err)
	}
	if rec.reqs[0].header.Get("Idempotency-Key") != "mine-1" || rec.reqs[0].body != `{"name":"n"}` {
		t.Fatalf("%+v", rec.reqs[0])
	}
	// an unmarked PUT and a DELETE are keyed too
	srv, rec = script(t, status(200, thingBody("")), status(204, ""))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	if _, err := svc.Replace(context.Background(), "t-1", testWriteParams{}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(context.Background(), "t-1", nil); err != nil {
		t.Fatal(err)
	}
	if !uuidV4.MatchString(rec.reqs[0].header.Get("Idempotency-Key")) || !uuidV4.MatchString(rec.reqs[1].header.Get("Idempotency-Key")) || rec.reqs[1].method != "DELETE" {
		t.Fatalf("%+v", rec.reqs)
	}
	// the PUT is connect-only: not sent again after a failure once it was written
	closer := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}
	srv, rec = script(t, closer, status(200, thingBody("")))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	_, err := svc.Replace(context.Background(), "t-1", testWriteParams{})
	if ce := asConnectionError(t, err); !ce.Sent || rec.count() != 1 {
		t.Fatalf("%+v after %d sends", ce, rec.count())
	}
	// a GET with the option is refused before anything is sent
	srv, rec = script(t, status(200, thingBody("")))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	_, err = svc.View(context.Background(), "t-1", nil, option.WithIdempotencyKey("k"))
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Option != "WithIdempotencyKey" || rec.count() != 0 {
		t.Fatalf("%v after %d sends", err, rec.count())
	}
	// an answer that is not what the operation promises is an unexpected response; a 204 for an operation with data is too
	srv, _ = script(t, status(200, `{"data":null}`))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	if _, err := svc.View(context.Background(), "t-1", nil); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("null data: %v", err)
	}
	srv, _ = script(t, status(200, `{"data":{"id":"x"}}`))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	if err := svc.Delete(context.Background(), "t-1", nil); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("an empty operation answered with data: %v", err)
	}
}
