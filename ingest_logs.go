package watchtower15

import (
	"context"

	"github.com/watchtower15/watchtower15-go/option"
)

// LogsPublisher pushes log lines. It needs a log source token (option.WithLogsToken).
type LogsPublisher struct {
	c *core
}

// Push sends the lines in chunks of at most 1,000 lines and 5,000,000 bytes.
func (p *LogsPublisher) Push(ctx context.Context, lines []LogLine, opts ...option.RequestOption) (*IngestResult, error) {
	panic("not implemented")
}
