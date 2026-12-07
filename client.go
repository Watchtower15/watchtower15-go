package watchtower15

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"

	"github.com/watchtower15/watchtower15-go/v2/internal/clientlink"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func init() {
	clientlink.Lookup = func(v any) (clientlink.Info, bool) {
		c, ok := v.(*Client)
		if !ok || c == nil || c.core == nil {
			return clientlink.Info{}, false
		}
		return clientlink.Info{Clock: c.core.clock, Logger: c.core.logger, LogsTokenHash: c.core.logsTokenHash()}, true
	}
}

// Client is the WatchTower15 client: three credentials checked locally, one transport, typed errors and safe retries. It is safe for concurrent use: build one and
// share it. Every print of a client, in any format, shows the masked credentials only.
type Client struct {
	APIServices

	// Ingest holds the publishers of the ingest endpoints.
	Ingest *IngestServices

	core   *core
	runner *runner
}

// NewClient builds a client from options. It reads no environment unless option.WithEnvironment is given, and options apply in order, so a later one wins.
// A credential is checked here, but a call that needs one the client lacks is refused when it is made, with a *ConfigError.
func NewClient(opts ...option.RequestOption) (*Client, error) {
	cfg := newRequestConfig()
	for _, o := range opts {
		if err := o.Apply(cfg); err != nil {
			return nil, err
		}
	}
	c, err := newCore(cfg)
	if err != nil {
		return nil, err
	}
	client := &Client{core: c, runner: &runner{core: c}}
	client.APIServices = newAPIServices(client.runner)
	client.Ingest = &IngestServices{Metrics: &MetricsPublisher{c: c}, Logs: &LogsPublisher{c: c}}
	return client, nil
}

// describe is the masked form of the client: its settings, with each credential shortened to its prefix and four characters.
func (c *Client) describe() string {
	if c == nil || c.core == nil {
		return "watchtower15.Client(nil)"
	}
	d := c.core.describe()
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, d[k]))
	}
	return "watchtower15.Client{" + strings.Join(parts, " ") + "}"
}

// Format prints the masked form whatever the verb.
func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.describe()) }

// GoString is the masked form for %#v.
func (c *Client) GoString() string { return c.describe() }

// LogValue is the masked form for log/slog.
func (c *Client) LogValue() slog.Value {
	if c == nil || c.core == nil {
		return slog.StringValue("watchtower15.Client(nil)")
	}
	d := c.core.describe()
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attrs := make([]slog.Attr, 0, len(keys))
	for _, k := range keys {
		attrs = append(attrs, slog.Any(k, d[k]))
	}
	return slog.GroupValue(attrs...)
}

// MarshalJSON writes the masked form.
func (c *Client) MarshalJSON() ([]byte, error) {
	if c == nil || c.core == nil {
		return []byte("null"), nil
	}
	return json.Marshal(c.core.describe())
}

// UserAgent is the User-Agent the client sends: watchtower15-go/<version> go/<major.minor>, then the framework and the application info when set.
func (c *Client) UserAgent() string { return c.core.userAgent }
