// Package wt15slog is a log/slog handler that ships records to WatchTower15 as log lines: it queues them, sends them in batches on a goroutine of its own, never blocks
// on the network, never returns an error to the application and never logs through itself.
package wt15slog

import (
	"bytes"
	"context"
	"log/slog"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/internal/breaker"
	"github.com/watchtower15/watchtower15-go/v2/internal/clientlink"
)

// Options configures a Handler. A zero field takes its default; only a non-zero value outside its bounds is clamped.
type Options struct {
	// Level is the least level shipped; the default is slog.LevelInfo.
	Level slog.Leveler

	// Stream names the stream the lines belong to; without it a top-level "logger" attribute does (logger.With("logger", name)). A name that does not match
	// [A-Za-z0-9._/@:+-]{1,255} is left out.
	Stream string

	// ReplaceAttr is slog.HandlerOptions' form: it can redact or drop an attribute before it is shipped.
	ReplaceAttr func(groups []string, a slog.Attr) slog.Attr

	// QueueSize is how many lines wait to be sent: 10,000 by default (zero or negative). A line that finds the queue full is dropped and counted as overflow.
	QueueSize int

	// FlushInterval is how often queued lines are sent: 5 seconds by default, from 1 to 60 seconds.
	FlushInterval time.Duration

	// ManualFlush starts no goroutine: lines wait in the queue, up to QueueSize, for Flush or Close, which send them in one push cut into chunks.
	ManualFlush bool
}

// FlushReport is what a Flush or a Close did: the lines sent and the lines not sent, by reason.
type FlushReport struct {
	// LinesSent is the number of lines the API accepted.
	LinesSent int

	// NotSent counts the lines that were not sent, by reason: config, missing_token, invalid_payload, volume_limit, rate_limited, held, connection, rejected_<status>,
	// internal, overflow and closed.
	NotSent map[string]int
}

// Handler is a slog.Handler. It is safe for concurrent use: build one and share it, and call Close at shutdown.
type Handler struct {
	sh      *shipper
	level   slog.Leveler
	stream  string
	replace func(groups []string, a slog.Attr) slog.Attr
	groups  []string
	tree    *obj
}

// NewHandler builds a handler on a client and, unless ManualFlush is set, starts its goroutine. A nil opts takes every default.
func NewHandler(client *watchtower15.Client, opts *Options) *Handler {
	if opts == nil {
		opts = &Options{}
	}
	info, _ := clientlink.Lookup(client)
	level := opts.Level
	if level == nil {
		level = slog.LevelInfo
	}
	queue := opts.QueueSize
	if queue <= 0 {
		queue = 10_000
	}
	interval := opts.FlushInterval
	if interval == 0 {
		interval = 5 * time.Second
	}
	interval = min(max(interval, time.Second), time.Minute)
	sh := newShipper(client, info, breaker.Process(), queue, interval, opts.ManualFlush)
	return &Handler{sh: sh, level: level, stream: opts.Stream, replace: opts.ReplaceAttr, tree: newObj()}
}

// Enabled reports whether the level is shipped; it reads the level only.
func (h *Handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

// WithAttrs returns a handler that ships the attributes with every record, sharing this one's queue.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := h.clone()
	target := c.tree
	for _, g := range c.groups {
		target = target.child(g)
	}
	for _, a := range attrs {
		c.add(target, c.groups, a)
		if len(c.groups) == 0 && a.Key == "logger" && a.Value.Kind() == slog.KindString && c.stream == "" {
			c.stream = a.Value.String()
		}
	}
	return c
}

// WithGroup returns a handler that nests the attributes that follow under the name, sharing this one's queue.
func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := h.clone()
	c.groups = append(append([]string(nil), c.groups...), name)
	return c
}

func (h *Handler) clone() *Handler {
	c := *h
	c.tree = h.tree.clone()
	return &c
}

// Handle maps the record to a line and queues it; it never blocks on the network and always returns nil. A record the SDK itself logged is dropped, so a client whose
// logger leads back to this handler cannot loop.
func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	defer func() { _ = recover() }()
	root := h.tree.clone()
	target := root
	for _, g := range h.groups {
		target = target.child(g)
	}
	stream := h.stream
	sdk := false
	r.Attrs(func(a slog.Attr) bool {
		if len(h.groups) == 0 && (a.Key == "wt15_sdk" || a.Key == "wt15_report") {
			sdk = true
			return false
		}
		h.add(target, h.groups, a)
		if len(h.groups) == 0 && a.Key == "logger" && a.Value.Kind() == slog.KindString && stream == "" {
			stream = a.Value.String()
		}
		return true
	})
	if sdk {
		return nil
	}
	if _, ok := h.tree.vals["wt15_sdk"]; ok {
		return nil
	}
	if _, ok := h.tree.vals["wt15_report"]; ok {
		return nil
	}
	message := r.Message
	if !root.empty() {
		var b bytes.Buffer
		root.write(&b)
		message += " " + b.String()
	}
	line := watchtower15.LogLine{Message: message, LogLevel: levelOf(r.Level), StreamName: stream}
	if !r.Time.IsZero() {
		line.LoggedAtUnixMilli = r.Time.UnixMilli()
	}
	h.sh.enqueue(line)
	return nil
}

// Flush sends the queued lines now and answers what was sent and what was not, by reason.
func (h *Handler) Flush(ctx context.Context) FlushReport { return h.sh.flush(ctx) }

// Close stops the goroutine and sends what is queued; later records are dropped and counted as closed.
func (h *Handler) Close(ctx context.Context) FlushReport { return h.sh.close(ctx) }
