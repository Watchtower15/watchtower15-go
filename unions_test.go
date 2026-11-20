package watchtower15

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const nextScan = `{"kind":"%s","at":1795161600123}`

func nextScans(kinds ...string) string {
	parts := make([]string, len(kinds))
	for i, k := range kinds {
		parts[i] = strings.Replace(nextScan, "%s", k, 1)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func domainBody(scans string) string {
	return `{"data":{"active":true,"name":"example.com","status":"active","next_scans":` + scans + `}}`
}

// G2: an answer with a field the SDK does not know and an enum value it does not know.
func TestG2UnknownFieldAndEnumValue(t *testing.T) {
	srv, _ := script(t, status(200, `{"data":{"active":true,"status":"quantum_state","brand_new":{"deep":[1,2]},"next_scans":`+nextScans("dns", "expiry", "ssl")+`}}`))
	c, _ := testClient(t, srv.URL)
	view, err := c.Domains.View(context.Background(), "d-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != "quantum_state" || !strings.Contains(string(view.RawJSON()), `"brand_new":{"deep":[1,2]}`) {
		t.Fatalf("status %q raw %s", view.Status, view.RawJSON())
	}
}

// G12: tuples and unions.
func TestG12TuplesAndUnions(t *testing.T) {
	// a tuple: three items, two (the call fails), four (the known three read, all four kept)
	srv, _ := script(t, status(200, domainBody(nextScans("dns", "expiry", "ssl"))), status(200, domainBody(nextScans("dns", "expiry"))), status(200, domainBody(nextScans("dns", "expiry", "ssl", "extra"))))
	c, _ := testClient(t, srv.URL)
	view, err := c.Domains.View(context.Background(), "d-1", nil)
	if err != nil || view.NextScans.DNS.Kind != "dns" || view.NextScans.Expiry.Kind != "expiry" || view.NextScans.SSL.Kind != "ssl" || view.NextScans.DNS.At == nil {
		t.Fatalf("three items: %+v %v", view, err)
	}
	if _, err := c.Domains.View(context.Background(), "d-1", nil); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("two items: %v", err)
	}
	view, err = c.Domains.View(context.Background(), "d-1", nil)
	if err != nil || view.NextScans.SSL.Kind != "ssl" || string(view.NextScans.RawJSON()) != nextScans("dns", "expiry", "ssl", "extra") {
		t.Fatalf("four items: %v raw %s", err, view.NextScans.RawJSON())
	}
	// a union chosen by its const
	srv, _ = script(t, status(200, `{"data":[{"kind":"posture","check":"ssh"},{"kind":"vulnerability","cve":"CVE-1"},{"kind":"other","x":1}]}`), status(200, `{"data":["text"]}`))
	c, _ = testClient(t, srv.URL)
	svc := &testService{r: &runner{core: c.core}}
	items, err := svc.Findings(context.Background(), nil)
	if err != nil || len(items) != 3 {
		t.Fatalf("%v %v", items, err)
	}
	if p, ok := items[0].AsTestFindingPosture(); !ok || p.Check != "ssh" || items[0].Variant() != "testFindingPosture" {
		t.Fatalf("posture: %+v", items[0])
	}
	if _, ok := items[0].AsTestFindingVulnerability(); ok {
		t.Fatal("the posture is also a vulnerability")
	}
	if v, ok := items[1].AsTestFindingVulnerability(); !ok || v.CVE != "CVE-1" {
		t.Fatalf("vulnerability: %+v", items[1])
	}
	if _, ok := items[1].AsTestFindingPosture(); ok {
		t.Fatal("the vulnerability is also a posture")
	}
	// an object that fits no member decodes as itself, the call succeeding
	_, p := items[2].AsTestFindingPosture()
	_, v := items[2].AsTestFindingVulnerability()
	if items[2].Variant() != "" || p || v || string(items[2].RawJSON()) != `{"kind":"other","x":1}` {
		t.Fatalf("other: %+v raw %s", items[2], items[2].RawJSON())
	}
	// an item that is not an object fails the call, naming the union
	_, err = svc.Findings(context.Background(), nil)
	if !errors.Is(err, ErrUnexpectedResponse) || !strings.Contains(err.Error(), "testFinding") {
		t.Fatalf("a string item: %v", err)
	}
	// a union chosen by required properties: the first member whose are all present
	srv, _ = script(t, status(200, `{"data":{"status":"none"}}`), status(200, `{"data":{"status":"running"}}`))
	c, _ = testClient(t, srv.URL)
	svc = &testService{r: &runner{core: c.core}}
	for _, want := range []string{"none", "running"} {
		got, err := svc.Result(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		first, ok := got.AsTestTestResultFirst()
		if !ok || first.Status != want || got.Variant() != "testTestResultFirst" {
			t.Fatalf("%s: %+v", want, got)
		}
		if _, ok := got.AsTestTestResultSecond(); ok {
			t.Fatal("both members")
		}
	}
	// an untyped value stays the bytes as received
	srv, _ = script(t, status(200, `{"data":{"a":{"x": 1},"b":[1, 2]}}`))
	c, _ = testClient(t, srv.URL)
	policies, err := c.ServerProfiles.IndicatorPolicies(context.Background(), "p-1", nil)
	if err != nil || string(policies["a"]) != `{"x": 1}` || string(policies["b"]) != `[1, 2]` {
		t.Fatalf("%v %v", policies, err)
	}
}
