package watchtower15

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/watchtower15/watchtower15-go/v2/internal/chunk"
)

// IngestServices holds the two publishers of the ingest endpoints, which take a source token rather than an API key.
type IngestServices struct {
	// Metrics pushes custom metric points and lists the token's source.
	Metrics *MetricsPublisher

	// Logs pushes log lines.
	Logs *LogsPublisher
}

var callerKey = regexp.MustCompile(`^[!-~]{1,100}$`)

// The operation names of the ingest calls, as ResponseInfo and the fakes name them.
const (
	opMetricsPush = "ingest.metrics.push"
	opMetricsList = "ingest.metrics.list"
	opLogsPush    = "ingest.logs.push"
)

const (
	pathMetrics = "/api/metric-sources/ingest"
	pathLogs    = "/api/log-sources/ingest"
)

// pushPlan is what one push needs beyond its items.
type pushPlan struct {
	kind        string
	envelopeKey string
	countField  string
	op          string
	url         string
	credential  string
	maxItems    int
	maxBytes    int
}

func invalidPayload(index int, reason string) *InvalidPayloadError {
	return &InvalidPayloadError{Index: index, Reason: reason}
}

// pushChunks cuts the encoded items into chunks under the caps, gzips and keys each, sends them in order and folds the answers. A failing chunk n returns the error with
// Partial holding the chunks before it; an empty push sends nothing.
func (c *core) pushChunks(ctx context.Context, plan pushPlan, items [][]byte, backfill []bool, settings *callSettings) (*IngestResult, error) {
	chunks, err := chunk.Cut(plan.envelopeKey, items, backfill, plan.maxItems, plan.maxBytes)
	if err != nil {
		var ie *chunk.ItemError
		if errors.As(err, &ie) {
			return nil, invalidPayload(ie.Index, ie.Error())
		}
		return nil, err
	}
	bearerForHash, err := c.credential(ctx, plan.credential)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(bearerForHash))
	tokenHash := hex.EncodeToString(sum[:])
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	result := emptyResult(plan.kind)
	for index, ch := range chunks {
		var key string
		if settings.idempotencyKey != "" {
			key = settings.idempotencyKey
			if len(chunks) > 1 {
				key += "/" + strconv.Itoa(index)
			}
		} else {
			bodyHash := sha256.Sum256(ch.JSON)
			material := tokenHash + "\n" + strconv.Itoa(index) + "\n" + hex.EncodeToString(bodyHash[:])
			if !ch.Backfill {
				material += "\n" + nonce
			}
			digest := sha256.Sum256([]byte(material))
			key = "wt15go-" + hex.EncodeToString(digest[:])
		}
		body, err := chunk.Gzip(ch.JSON)
		if err != nil {
			return nil, err
		}
		header := http.Header{}
		header.Set("Content-Type", "application/json")
		header.Set("Idempotency-Key", key)
		res, _, err := c.send(ctx, &sendSpec{api: apiIngest, op: plan.op, method: http.MethodPost, url: plan.url, credential: plan.credential, policy: policyIdempotentWrite, header: header, body: body, settings: settings})
		if err != nil {
			var e *Error
			if errors.As(err, &e) && result.Chunks > 0 {
				partial := *result
				e.Partial = &partial
			}
			return nil, err
		}
		var env struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(res.Body, &env); err != nil {
			return nil, unexpected(plan.op, res.Status, "the answer does not decode: "+err.Error())
		}
		var data map[string]json.RawMessage
		_ = json.Unmarshal(env.Data, &data)
		result.Chunks++
		result.Sent += ch.Count
		var accepted bool
		if json.Unmarshal(data["accepted"], &accepted) == nil && accepted {
			result.Accepted = true
		}
		var n int64
		if json.Unmarshal(data[plan.countField], &n) == nil {
			result.Count += n
		}
		var batch string
		if json.Unmarshal(data["batch_id"], &batch) == nil && batch != "" {
			result.BatchIDs = append(result.BatchIDs, batch)
		}
		result.IdempotencyKeys = append(result.IdempotencyKeys, key)
		result.Raw = append(result.Raw, append(json.RawMessage(nil), env.Data...))
		if plan.kind == "metrics" {
			var rejected map[string]int64
			if json.Unmarshal(data["rejected"], &rejected) == nil {
				for reason, v := range rejected {
					result.Rejected[RejectionReason(reason)] += v
				}
			}
		}
	}
	return result, nil
}

// checkCallerKey applies the ingest rule to a caller's key: 1 to 100 visible ASCII characters, no space.
func checkCallerKey(settings *callSettings) error {
	if settings.idempotencyKey != "" && !callerKey.MatchString(settings.idempotencyKey) {
		return invalidPayload(-1, "the idempotency key "+strconv.Quote(settings.idempotencyKey)+" must be 1 to 100 printable ASCII characters, with no space")
	}
	return nil
}
