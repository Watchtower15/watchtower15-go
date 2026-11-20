package wt15slog

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/slogtest"
	"testing/synctest"
	"time"
)

// decodeLine splits a pushed message into its text and its attributes object: the text, then after a space a JSON object, left out when there are no attributes.
func decodeLine(msg string) (string, map[string]any) {
	for i := 0; i+1 < len(msg); i++ {
		if msg[i] == ' ' && msg[i+1] == '{' {
			var attrs map[string]any
			if err := json.Unmarshal([]byte(msg[i+1:]), &attrs); err == nil {
				return msg[:i], attrs
			}
		}
	}
	return msg, nil
}

// L1: the standard library's handler test, over the lines the handler sends.
func TestL1Slogtest(t *testing.T) {
	var s *stub
	var h *Handler
	slogtest.Run(t, func(t *testing.T) slog.Handler {
		s = &stub{}
		h = manual(t, newClient(t, s, nil), Options{Level: slog.LevelDebug})
		return h
	}, func(t *testing.T) map[string]any {
		h.Flush(context.Background())
		pushes := s.all()
		if len(pushes) != 1 || len(pushes[0].lines) != 1 {
			t.Fatalf("pushes %+v", pushes)
		}
		line := pushes[0].lines[0]
		msg, attrs := decodeLine(line["message"])
		out := map[string]any{slog.MessageKey: msg, slog.LevelKey: strings.ToUpper(line["log_level"])}
		if at, ok := line["logged_at"]; ok {
			out[slog.TimeKey] = at
		}
		for k, v := range attrs {
			out[k] = v
		}
		return out
	})
}

// L2: Enabled below the level, and each level of the map.
func TestL2LevelMap(t *testing.T) {
	s := &stub{}
	h := manual(t, newClient(t, s, nil), Options{Level: slog.Level(-100)})
	if h2 := manual(t, newClient(t, s, nil), Options{}); h2.Enabled(context.Background(), slog.LevelDebug) || !h2.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("the default level is Info")
	}
	if h3 := manual(t, newClient(t, s, nil), Options{Level: slog.LevelWarn}); h3.Enabled(context.Background(), slog.LevelInfo) || !h3.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("Enabled ignores the level")
	}
	cases := map[slog.Level]string{
		-8: "debug", -4: "debug", -1: "debug", 0: "info", 1: "info", 2: "notice", 3: "notice", 4: "warning", 7: "warning", 8: "error", 11: "error", 12: "critical",
		15: "critical", 16: "alert", 19: "alert", 20: "emergency", 100: "emergency",
	}
	logger := slog.New(h)
	for level := range cases {
		logger.Log(context.Background(), level, fmt.Sprintf("level %d", level))
	}
	h.Flush(context.Background())
	got := map[string]string{}
	for _, l := range s.all()[0].lines {
		got[l["message"]] = l["log_level"]
	}
	for level, want := range cases {
		if got[fmt.Sprintf("level %d", level)] != want {
			t.Errorf("level %d: %q, want %q", level, got[fmt.Sprintf("level %d", level)], want)
		}
	}
	if got["level 4"] != "warning" || got["level 8"] != "error" || got["level 0"] != "info" || got["level -4"] != "debug" {
		t.Fatal("the four standard levels do not land on their namesakes")
	}
}

// L3: groups, attributes and ReplaceAttr.
func TestL3GroupsAndReplaceAttr(t *testing.T) {
	s := &stub{}
	h := manual(t, newClient(t, s, nil), Options{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if a.Key == "password" {
			return slog.Attr{}
		}
		return a
	}})
	slog.New(h).WithGroup("req").With("id", 7).Info("handled", "password", "hunter2", "path", "/x<y>")
	slog.New(h).Info("plain", "n", 1, slog.Group("g", slog.String("a", "b")), slog.Group("empty"))
	h.Flush(context.Background())
	lines := s.all()[0].lines
	if lines[0]["message"] != `handled {"req":{"id":7,"path":"/x<y>"}}` {
		t.Fatalf("%q", lines[0]["message"])
	}
	if strings.Contains(lines[0]["message"], "hunter2") || lines[1]["message"] != `plain {"n":1,"g":{"a":"b"}}` {
		t.Fatalf("%q", lines[1]["message"])
	}
	// no attributes: the message alone
	slog.New(h).Info("bare")
	h.Flush(context.Background())
	if got := s.all()[1].lines[0]["message"]; got != "bare" {
		t.Fatalf("%q", got)
	}
	// values: an error, a duration, a time, a struct
	slog.New(h).Info("v", "err", fmt.Errorf("boom"), "d", 1500*time.Millisecond, "t", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), "s", struct{ A int }{3}, "f", 1.5, "b", true)
	h.Flush(context.Background())
	msg, attrs := decodeLine(s.all()[2].lines[0]["message"])
	if msg != "v" || attrs["err"] != "boom" || attrs["d"] != float64(1_500_000_000) || attrs["t"] != "2026-01-02T03:04:05Z" || attrs["f"] != 1.5 || attrs["b"] != true {
		t.Fatalf("%v", attrs)
	}
}

// L4: a batch of 1,000 lines goes at once, fewer wait for the interval, and a full queue drops and counts.
func TestL4BatchingAndOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &stub{}
		h := NewHandler(newClient(t, s, nil), &Options{})
		logger := slog.New(h)
		for i := 0; i < 1000; i++ {
			logger.Info("line")
		}
		synctest.Wait()
		if s.count() != 1 || len(s.all()[0].lines) != 1000 {
			t.Fatalf("%d pushes", s.count())
		}
		for i := 0; i < 10; i++ {
			logger.Info("slow")
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if s.count() != 1 {
			t.Fatalf("sent before the interval: %d pushes", s.count())
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if s.count() != 2 || len(s.all()[1].lines) != 10 {
			t.Fatalf("%d pushes", s.count())
		}
		h.Close(context.Background())
	})
	s := &stub{}
	h := manual(t, newClient(t, s, nil), Options{QueueSize: 10_000})
	logger := slog.New(h)
	for i := 0; i < 10_001; i++ {
		logger.Info("line")
	}
	rep := h.Flush(context.Background())
	if rep.LinesSent != 10_000 || rep.NotSent["overflow"] != 1 || s.count() != 10 {
		t.Fatalf("%+v after %d pushes", rep, s.count())
	}
	if again := h.Flush(context.Background()); again.LinesSent != 0 || len(again.NotSent) != 0 {
		t.Fatalf("%+v", again)
	}
}

// L8: a stream name that does not match the pattern is left out.
func TestL8BadStreamName(t *testing.T) {
	s := &stub{}
	h := manual(t, newClient(t, s, nil), Options{Stream: "bad name!"})
	slog.New(h).Info("x")
	h.Flush(context.Background())
	if _, has := s.all()[0].lines[0]["stream_name"]; has {
		t.Fatalf("%+v", s.all()[0].lines[0])
	}
	good := manual(t, newClient(t, s, nil), Options{Stream: "web/app:1"})
	slog.New(good).Info("x")
	good.Flush(context.Background())
	if got := s.all()[1].lines[0]["stream_name"]; got != "web/app:1" {
		t.Fatalf("%q", got)
	}
}

// L10 (the stream cases): a top-level logger attribute names the stream when no Stream is given.
func TestL10LoggerAttribute(t *testing.T) {
	s := &stub{}
	h := manual(t, newClient(t, s, nil), Options{})
	slog.New(h).With("logger", "checkout").Info("a")
	slog.New(h).With("logger", "my app").Info("b")
	slog.New(h).Info("c", "logger", "from-record")
	slog.New(h).WithGroup("g").Info("d", "logger", "nested")
	explicit := manual(t, newClient(t, s, nil), Options{Stream: "set"})
	slog.New(explicit).With("logger", "ignored").Info("e")
	h.Flush(context.Background())
	explicit.Flush(context.Background())
	byMsg := map[string]map[string]string{}
	for _, p := range s.all() {
		for _, l := range p.lines {
			m, _ := decodeLine(l["message"])
			byMsg[m] = l
		}
	}
	if byMsg["a"]["stream_name"] != "checkout" {
		t.Fatalf("%+v", byMsg["a"])
	}
	if _, has := byMsg["b"]["stream_name"]; has {
		t.Fatalf("%+v", byMsg["b"])
	}
	if byMsg["c"]["stream_name"] != "from-record" || byMsg["d"]["stream_name"] != "" || byMsg["e"]["stream_name"] != "set" {
		t.Fatalf("%+v %+v %+v", byMsg["c"], byMsg["d"], byMsg["e"])
	}
}

// L12: zero options take the defaults; a value outside its bounds is clamped.
func TestL12Options(t *testing.T) {
	c := newClient(t, &stub{}, nil)
	cases := []struct {
		o        Options
		size     int
		interval time.Duration
	}{
		{Options{}, 10_000, 5 * time.Second},
		{Options{FlushInterval: 100 * time.Millisecond}, 10_000, time.Second},
		{Options{FlushInterval: 5 * time.Minute}, 10_000, time.Minute},
		{Options{FlushInterval: -time.Second}, 10_000, time.Second},
		{Options{QueueSize: -1}, 10_000, 5 * time.Second},
		{Options{QueueSize: 50, FlushInterval: 7 * time.Second}, 50, 7 * time.Second},
	}
	for _, tc := range cases {
		tc.o.ManualFlush = true
		h := NewHandler(c, &tc.o)
		if h.sh.size != tc.size || h.sh.interval != tc.interval {
			t.Errorf("%+v: %d %v", tc.o, h.sh.size, h.sh.interval)
		}
	}
	if h := NewHandler(c, nil); h.level.Level() != slog.LevelInfo || h.sh.size != 10_000 {
		t.Fatal("a nil Options takes every default")
	}
}
