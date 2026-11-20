package watchtower15

import (
	"bytes"
	"encoding/json"
	"math"
	"time"
)

// MetricPoint is one custom metric point: a metric named by its key (with a MetricType, which makes the metric when it is new) or by its uuid, a value and when it
// was recorded. At least one of Metric and MetricUUID must be given; the SDK does not check it before sending, the API does. A zero RecordedAt is left out (the server
// stamps it); a point older than 30 days is a backfill.
type MetricPoint struct {
	// Metric is the metric's key.
	Metric string `json:"metric,omitempty"`

	// MetricType is "count" or "level"; it is needed when the point names the metric by its key.
	MetricType MetricType `json:"metric_type,omitempty"`

	// MetricUUID names an existing metric by its uuid.
	MetricUUID string `json:"metric_uuid,omitempty"`

	// RecordedAt is when the value was recorded, written as epoch milliseconds.
	RecordedAt time.Time `json:"recorded_at,omitzero"`

	// Value is the value; it must be finite.
	Value float64 `json:"value"`
}

type metricPointWire struct {
	Metric     string     `json:"metric,omitempty"`
	MetricType MetricType `json:"metric_type,omitempty"`
	MetricUUID string     `json:"metric_uuid,omitempty"`
	RecordedAt *int64     `json:"recorded_at,omitempty"`
	Value      float64    `json:"value"`
}

// MarshalJSON writes the point with recorded_at as epoch milliseconds.
func (p MetricPoint) MarshalJSON() ([]byte, error) {
	w := metricPointWire{Metric: p.Metric, MetricType: p.MetricType, MetricUUID: p.MetricUUID, Value: p.Value}
	if !p.RecordedAt.IsZero() {
		ms := p.RecordedAt.UnixMilli()
		w.RecordedAt = &ms
	}
	return marshalLiteral(w)
}

// LogLine is one log line. Message must not be blank; a zero LoggedAt is left out (the server stamps it), and a time is written in UTC as 2006-01-02T15:04:05.000Z.
// Message and RawLine are cut at 65,536 UTF-8 bytes on a character boundary and invalid UTF-8 in them becomes U+FFFD.
type LogLine struct {
	// LogLevel is the line's level.
	LogLevel LogLevel `json:"log_level,omitempty"`

	// LogSource names the log source by uuid when the token's source is not the only one.
	LogSource string `json:"log_source,omitempty"`

	// LoggedAt is when the line was logged, written in UTC as 2006-01-02T15:04:05.000Z.
	LoggedAt time.Time `json:"logged_at,omitzero"`

	// LoggedAtUnixMilli, when not zero, is written as logged_at in epoch milliseconds in place of LoggedAt: the form the slog handler sends.
	LoggedAtUnixMilli int64 `json:"-"`

	// Message is the line's text.
	Message string `json:"message"`

	// RawLine is the unparsed line, when Message is a parsed form of it.
	RawLine string `json:"raw_line,omitempty"`

	// StreamName names the stream the line belongs to.
	StreamName string `json:"stream_name,omitempty"`
}

type logLineWire struct {
	LogLevel   LogLevel `json:"log_level,omitempty"`
	LogSource  string   `json:"log_source,omitempty"`
	LoggedAt   any      `json:"logged_at,omitempty"`
	Message    string   `json:"message"`
	RawLine    string   `json:"raw_line,omitempty"`
	StreamName string   `json:"stream_name,omitempty"`
}

// logTime is the form a log line's time is written in.
const logTime = "2006-01-02T15:04:05.000Z"

// MarshalJSON writes the line with logged_at in UTC.
func (l LogLine) MarshalJSON() ([]byte, error) {
	w := logLineWire{LogLevel: l.LogLevel, LogSource: l.LogSource, Message: l.Message, RawLine: l.RawLine, StreamName: l.StreamName}
	switch {
	case l.LoggedAtUnixMilli != 0:
		w.LoggedAt = l.LoggedAtUnixMilli
	case !l.LoggedAt.IsZero():
		w.LoggedAt = l.LoggedAt.UTC().Format(logTime)
	}
	return marshalLiteral(w)
}

// marshalLiteral is json.Marshal without HTML escaping, so a byte is counted as it is sent.
func marshalLiteral(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }
