package watchtower15

import (
	"context"
	"strconv"
	"strings"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/utf8cut"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// LogsPublisher pushes log lines. It needs a log source token (option.WithLogsToken).
type LogsPublisher struct {
	c *core
}

// Push sends the lines in chunks of at most 1,000 lines and 5,000,000 bytes, each gzipped and keyed as a metric push is. An empty push sends nothing. A line whose
// Message is blank is refused as an *InvalidPayloadError naming its index, before anything is sent. Message and RawLine are cut at 65,536 UTF-8 bytes on a character
// boundary, and invalid UTF-8 in a string becomes U+FFFD. A chunk that fails returns its *Error with Partial holding the chunks before it.
func (p *LogsPublisher) Push(ctx context.Context, lines []LogLine, opts ...option.RequestOption) (*IngestResult, error) {
	if len(lines) == 0 {
		return emptyResult("logs"), nil
	}
	if _, err := p.c.credential(ctx, credentials.KindLogsToken); err != nil {
		return nil, err
	}
	settings, err := p.c.settingsFor(opts, false)
	if err != nil {
		return nil, err
	}
	h := house()
	items := make([][]byte, 0, len(lines))
	for i, line := range lines {
		if strings.TrimSpace(line.Message) == "" {
			return nil, invalidPayload(i, "line "+strconv.Itoa(i)+" needs a Message that is not blank")
		}
		line.Message = utf8cut.Cut(line.Message, h.Caps.MessageBytes)
		line.RawLine = utf8cut.Cut(line.RawLine, h.Caps.MessageBytes)
		b, err := marshalLiteral(line)
		if err != nil {
			return nil, invalidPayload(i, "line "+strconv.Itoa(i)+" cannot be encoded as JSON: "+err.Error())
		}
		items = append(items, b)
	}
	if err := checkCallerKey(settings); err != nil {
		return nil, err
	}
	return p.c.pushChunks(ctx, pushPlan{kind: "logs", envelopeKey: "lines", countField: "lines", op: opLogsPush, url: p.c.ingestURL + pathLogs, credential: credentials.KindLogsToken,
		maxItems: h.Caps.Logs.MaxItems, maxBytes: h.Caps.Logs.MaxBytes}, items, nil, settings)
}
