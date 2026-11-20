package watchtower15

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func linesAnswer(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	zr, _ := gzip.NewReader(bytes.NewReader(raw))
	plain, _ := io.ReadAll(zr)
	var env struct {
		Lines []json.RawMessage `json:"lines"`
	}
	_ = json.Unmarshal(plain, &env)
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"status":"success","data":{"accepted":true,"lines":%d,"batch_id":"l-%d"}}`, len(env.Lines), len(raw))
}

func decodedLines(t *testing.T, body string) []map[string]string {
	t.Helper()
	var env struct {
		Lines []map[string]string `json:"lines"`
	}
	if err := json.Unmarshal(gunzip(t, body), &env); err != nil {
		t.Fatal(err)
	}
	return env.Lines
}

// I7: the log publisher's lines: blank messages refused, long ones cut on a character boundary, invalid UTF-8 substituted.
func TestI7LogLines(t *testing.T) {
	srv, rec := script(t, linesAnswer)
	c, fc := testClient(t, srv.URL)
	at := time.Date(2026, 11, 20, 9, 30, 15, 123_000_000, time.UTC)
	got, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: "hello <world> & co", LogLevel: LogLevelWarning, StreamName: "app", LoggedAt: at.In(time.FixedZone("x", 3600))}, {Message: "plain"}})
	if err != nil || got.Kind != "logs" || got.Count != 2 || got.Sent != 2 || got.Chunks != 1 || len(got.Rejected) != 0 || !ingestKey.MatchString(got.IdempotencyKeys[0]) {
		t.Fatalf("%+v %v", got, err)
	}
	r := rec.reqs[0]
	if r.header.Get("Authorization") != "Bearer "+testLogsToken || r.header.Get("Content-Encoding") != "" || r.method != "POST" {
		t.Fatalf("%+v", r)
	}
	if want := `{"lines":[{"log_level":"warning","logged_at":"2026-11-20T09:30:15.123Z","message":"hello <world> & co","stream_name":"app"},{"message":"plain"}]}`; string(gunzip(t, r.body)) != want {
		t.Fatalf("body %s\nwant %s", gunzip(t, r.body), want)
	}
	// a blank message is refused with its index, nothing sent
	before := rec.count()
	for _, bad := range []string{"", "   ", "\t\n"} {
		_, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: "ok"}, {Message: bad}})
		var ip *InvalidPayloadError
		if !errors.As(err, &ip) || ip.Index != 1 {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if rec.count() != before {
		t.Fatal("a refused push sent a request")
	}
	// 70,000 bytes with a 4-byte character across the cut at 65,536
	msg := strings.Repeat("a", 65_534) + "😀" + strings.Repeat("b", 4_000)
	raw := strings.Repeat("r", 65_535) + "é" + "tail"
	if _, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: msg, RawLine: raw}}); err != nil {
		t.Fatal(err)
	}
	line := decodedLines(t, rec.reqs[before].body)[0]
	if line["message"] != strings.Repeat("a", 65_534) || len(line["message"]) != 65_534 || strings.ContainsRune(line["message"], '�') {
		t.Fatalf("message cut: %d bytes", len(line["message"]))
	}
	if line["raw_line"] != strings.Repeat("r", 65_535) {
		t.Fatalf("raw_line cut: %d bytes", len(line["raw_line"]))
	}
	// a cut that falls on a boundary keeps every character
	exact := strings.Repeat("é", 32_768)
	if _, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: exact + "more"}}); err != nil {
		t.Fatal(err)
	}
	if decodedLines(t, rec.reqs[before+1].body)[0]["message"] != exact {
		t.Fatal("a cut on a boundary lost a character")
	}
	// invalid UTF-8 becomes U+FFFD
	if _, err := c.Ingest.Logs.Push(context.Background(), []LogLine{{Message: "bad \xff\xfe bytes", StreamName: "s\xc3"}}); err != nil {
		t.Fatal(err)
	}
	line = decodedLines(t, rec.reqs[before+2].body)[0]
	if line["message"] != "bad �� bytes" || line["stream_name"] != "s�" {
		t.Fatalf("%q %q", line["message"], line["stream_name"])
	}
	// 2,500 lines: three chunks, the 1,000-line cap
	srv, rec = script(t, linesAnswer)
	c, _ = testClient(t, srv.URL)
	many := make([]LogLine, 2500)
	for i := range many {
		many[i] = LogLine{Message: fmt.Sprintf("line %d", i)}
	}
	got, err = c.Ingest.Logs.Push(context.Background(), many)
	if err != nil || got.Chunks != 3 || got.Count != 2500 || len(rec.reqs) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	// an empty push needs no token and sends nothing; a push with no log token is refused naming it
	bare := mustClient(t)
	if got, err := bare.Ingest.Logs.Push(context.Background(), nil); err != nil || got.Kind != "logs" || got.Chunks != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := bare.Ingest.Logs.Push(context.Background(), []LogLine{{Message: "x"}}); err == nil || !strings.Contains(err.Error(), "WT15_LOGS_TOKEN") || !strings.Contains(err.Error(), "WithLogsToken") {
		t.Fatalf("%v", err)
	}
	_ = fc
}
