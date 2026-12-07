package watchtower15

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// MetricsPublisher pushes custom metric points and lists the token's source. It needs a metric source token (option.WithMetricsToken).
type MetricsPublisher struct {
	c *core
}

// Push sends the points in chunks of at most 1,000 points and 1,000,000 bytes, each gzipped and keyed, in order. An empty push sends nothing. A point with neither a
// MetricType nor a MetricUUID, with a type other than count or level, or with a value that is not finite is refused as an *InvalidPayloadError naming its index, before
// anything is sent; so is an item that alone is over the cap of one request, and a caller's key (option.WithIdempotencyKey) that is not 1 to 100 printable ASCII
// characters with no space. A caller's key is used as given for one chunk and as <key>/<index> for several. A chunk that fails returns its *Error with Partial holding
// the chunks before it, and the chunks after it are not sent. A point older than 30 days is keyed by its content, so sending it again is the same request.
func (p *MetricsPublisher) Push(ctx context.Context, points []MetricPoint, opts ...option.RequestOption) (*IngestResult, error) {
	if len(points) == 0 {
		return emptyResult("metrics"), nil
	}
	if _, err := p.c.credential(ctx, credentials.KindMetricsToken); err != nil {
		return nil, err
	}
	settings, err := p.c.settingsFor(opts, false)
	if err != nil {
		return nil, err
	}
	h := house()
	cutoff := p.c.clock.Now().Add(-time.Duration(h.Caps.BackfillAgeDays) * 24 * time.Hour)
	items := make([][]byte, 0, len(points))
	backfill := make([]bool, 0, len(points))
	for i, pt := range points {
		n := strconv.Itoa(i)
		if pt.MetricType == "" && pt.MetricUUID == "" {
			return nil, invalidPayload(i, "point "+n+" needs a MetricType (count or level)")
		}
		if pt.MetricType != "" && !slices.Contains(metricTypes, pt.MetricType) {
			return nil, invalidPayload(i, "point "+n+" has a MetricType that is not count or level")
		}
		if !finite(pt.Value) {
			return nil, invalidPayload(i, "point "+n+" has a value that is not finite")
		}
		b, err := marshalLiteral(pt)
		if err != nil {
			return nil, invalidPayload(i, "point "+n+" cannot be encoded as JSON: "+err.Error())
		}
		items = append(items, b)
		backfill = append(backfill, !pt.RecordedAt.IsZero() && pt.RecordedAt.Before(cutoff))
	}
	if err := checkCallerKey(settings); err != nil {
		return nil, err
	}
	return p.c.pushChunks(ctx, pushPlan{kind: "metrics", envelopeKey: "points", countField: "points", op: opMetricsPush, url: p.c.ingestURL + pathMetrics, credential: credentials.KindMetricsToken,
		maxItems: h.Caps.Metrics.MaxItems, maxBytes: h.Caps.Metrics.MaxBytes}, items, backfill, settings)
}

// List returns the token's source: its metrics, their status and the organisation's metric allowance.
func (p *MetricsPublisher) List(ctx context.Context, opts ...option.RequestOption) (*MetricSourceListing, error) {
	if _, err := p.c.credential(ctx, credentials.KindMetricsToken); err != nil {
		return nil, err
	}
	settings, err := p.c.settings(opts)
	if err != nil {
		return nil, err
	}
	if settings.idempotencyKey != "" {
		return nil, configError("WithIdempotencyKey", "", "option.WithIdempotencyKey (idempotency_key) is refused on a read")
	}
	res, _, err := p.c.send(ctx, &sendSpec{api: apiIngest, op: opMetricsList, method: http.MethodGet, url: p.c.ingestURL + pathMetrics, credential: credentials.KindMetricsToken,
		policy: policyRead, settings: settings})
	if err != nil {
		return nil, err
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(res.Body, &env); err != nil {
		return nil, unexpected(opMetricsList, res.Status, "the answer does not decode: "+err.Error())
	}
	var listing MetricSourceListing
	if err := json.Unmarshal(env.Data, &listing); err != nil {
		return nil, unexpected(opMetricsList, res.Status, "the answer does not decode: "+err.Error())
	}
	return &listing, nil
}
