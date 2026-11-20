package watchtower15

import "encoding/json"

// IngestResult is what a push sent and what the server accepted, summed over every chunk.
type IngestResult struct {
	// Kind is "metrics" or "logs".
	Kind string

	// Accepted is true when any chunk was accepted.
	Accepted bool

	// Count is the sum of the points (or lines) the server counted.
	Count int64

	// Sent is the number of items sent.
	Sent int

	// Rejected holds the points refused, by reason, every reason present at 0 for a metric push; empty for logs.
	Rejected map[RejectionReason]int64

	// BatchIDs are the batch ids the server gave, one per chunk.
	BatchIDs []string

	// IdempotencyKeys are the keys the chunks were sent with, in order.
	IdempotencyKeys []string

	// Chunks is the number of requests made.
	Chunks int

	// Raw holds each chunk's data as received.
	Raw []json.RawMessage
}

func emptyResult(kind string) *IngestResult {
	r := &IngestResult{Kind: kind, Rejected: map[RejectionReason]int64{}}
	if kind == "metrics" {
		for _, reason := range rejectionReasons {
			r.Rejected[reason] = 0
		}
	}
	return r
}

// RejectedTotal is the number of points refused, over every reason.
func (r *IngestResult) RejectedTotal() int64 {
	var n int64
	for _, v := range r.Rejected {
		n += v
	}
	return n
}

// SourceMetric is one metric of the token's source.
type SourceMetric struct {
	// Key is the metric's key.
	Key string `json:"key"`

	// Status is the metric's status.
	Status string `json:"status"`

	// Type is "count" or "level".
	Type string `json:"type"`

	// UUID is the metric's uuid.
	UUID string `json:"uuid"`
}

// MetricSourceLimits is the organisation's metric allowance.
type MetricSourceLimits struct {
	// MaxMetrics is the most metrics the organisation may have.
	MaxMetrics int64 `json:"max_metrics"`

	// Used is how many it has.
	Used int64 `json:"used"`
}

// MetricSourceListing is the token's source: its metrics, their status and the organisation's metric cap.
type MetricSourceListing struct {
	// Limits is the allowance.
	Limits MetricSourceLimits `json:"limits"`

	// Metrics are the source's metrics.
	Metrics []SourceMetric `json:"metrics"`

	raw json.RawMessage
}

// RawJSON returns the bytes the listing was read from.
func (l MetricSourceListing) RawJSON() json.RawMessage { return l.raw }

// UnmarshalJSON reads the listing and keeps its bytes.
func (l *MetricSourceListing) UnmarshalJSON(b []byte) error {
	type plain MetricSourceListing
	if err := json.Unmarshal(b, (*plain)(l)); err != nil {
		return err
	}
	l.raw = append(json.RawMessage(nil), b...)
	return nil
}
