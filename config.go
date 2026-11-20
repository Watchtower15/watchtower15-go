package watchtower15

import (
	"encoding/json"
	"sync"
	"time"
)

// houseConfig is gen_house.go's houseJSON, the defaults and caps every SDK shares, read once.
type houseConfig struct {
	Client struct {
		APIURL          string  `json:"api_url"`
		IngestURL       string  `json:"ingest_url"`
		TimeoutS        float64 `json:"timeout_s"`
		ConnectTimeoutS float64 `json:"connect_timeout_s"`
		MaxRetries      int     `json:"max_retries"`
		Bounds          struct {
			MaxRetries struct {
				Min int `json:"min"`
				Max int `json:"max"`
			} `json:"max_retries"`
			Timeout struct {
				Max float64 `json:"max"`
			} `json:"timeout_s"`
		} `json:"bounds"`
	} `json:"client"`
	Retry struct {
		BackoffBaseMS  int `json:"backoff_base_ms"`
		BackoffCapMS   int `json:"backoff_cap_ms"`
		Ingest429WaitS int `json:"ingest_429_wait_s"`
		MaxRetries     int `json:"max_retries"`
		MaxRetryWaitS  int `json:"max_retry_wait_s"`
	} `json:"retry"`
	Caps struct {
		BackfillAgeDays int `json:"backfill_age_days"`
		Logs            struct {
			MaxBytes int `json:"max_bytes"`
			MaxItems int `json:"max_items"`
		} `json:"logs"`
		MessageBytes int `json:"message_bytes"`
		Metrics      struct {
			MaxBytes int `json:"max_bytes"`
			MaxItems int `json:"max_items"`
		} `json:"metrics"`
	} `json:"caps"`
	Aggregator struct {
		CloseGraceS      int    `json:"close_grace_s"`
		ConnectTimeoutS  int    `json:"connect_timeout_s"`
		DeadlineS        int    `json:"deadline_s"`
		IntervalS        int    `json:"interval_s"`
		MaxBuckets       int    `json:"max_buckets"`
		MaxBucketsClamp  [2]int `json:"max_buckets_clamp"`
		MaxRequests      int    `json:"max_requests"`
		MaxRequestsClamp [2]int `json:"max_requests_clamp"`
		TimeoutS         int    `json:"timeout_s"`
	} `json:"aggregator"`
	Logs struct {
		ConnectTimeoutS int `json:"connect_timeout_s"`
		MaxRetries      int `json:"max_retries"`
		MaxRetryWaitS   int `json:"max_retry_wait_s"`
		TimeoutS        int `json:"timeout_s"`
	} `json:"logs"`
}

var (
	houseOnce sync.Once
	houseData houseConfig
)

// house returns the shared defaults and caps; the data is generated, so a failure to read it is a bug in the SDK.
func house() *houseConfig {
	houseOnce.Do(func() {
		if err := json.Unmarshal([]byte(houseJSON), &houseData); err != nil {
			panic("watchtower15: gen_house.go's houseJSON does not parse: " + err.Error())
		}
	})
	return &houseData
}

func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
