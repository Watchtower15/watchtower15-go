package watchtower15

// FlushReport is what one aggregator flush did: a value for a log line, a command to print and a test to assert. Its JSON names are PHP's.
type FlushReport struct {
	// Status is "flushed", "locked" (another run was in flight) or "disabled".
	Status string `json:"status"`

	// BucketsSent, BucketsEmpty and BucketsDropped count the buckets the run sent, found empty and dropped as too old.
	BucketsSent    int `json:"buckets_sent"`
	BucketsEmpty   int `json:"buckets_empty"`
	BucketsDropped int `json:"buckets_dropped"`

	// ChunksDropped counts the chunks the API refused or the SDK could not encode, which are dropped rather than sent again.
	ChunksDropped int `json:"chunks_dropped"`

	// Requests is the number of requests made and Points the number of points the API counted.
	Requests int   `json:"requests"`
	Points   int64 `json:"points"`

	// Rejected sums the reasons the API reported, non-zero ones only.
	Rejected map[string]int64 `json:"rejected"`

	// StopReason is why the run stopped early: auth, config, redirect, transport, internal or max_requests; empty when it did not.
	StopReason string `json:"stop_reason"`

	// Errors are the error counters this run read (and reset): invalid_key, negative_count, invalid_value, not_allowed, type_conflict, late_write, dropped_age,
	// dropped_rejected, auth, config, redirect, transport and internal.
	Errors map[string]int64 `json:"errors"`

	// ConfigProblems names each allow-list entry and the heartbeat key the aggregator refused, and why.
	ConfigProblems []string `json:"config_problems"`

	// HeartbeatAdded is true when the run counted the heartbeat.
	HeartbeatAdded bool `json:"heartbeat_added"`
}
