// Package option holds every option of the WatchTower15 client and of its calls. An option given to a call that only a client takes is refused with a
// *watchtower15.ConfigError.
package option

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
)

// RequestOption is an option of a client or of one call. It is an alias of the internal type, so that this package never imports the root package.
type RequestOption = requestconfig.RequestOption

func client(name string, apply func(*requestconfig.RequestConfig)) RequestOption {
	return requestconfig.NewOption(name, true, func(c *requestconfig.RequestConfig) error {
		apply(c)
		return nil
	})
}

func call(name string, apply func(*requestconfig.RequestConfig)) RequestOption {
	return requestconfig.NewOption(name, false, func(c *requestconfig.RequestConfig) error {
		apply(c)
		return nil
	})
}

// WithAPIKey sets the API key (WT15_API_KEY) that the /v1 operations send as a bearer token. A client option.
func WithAPIKey(key string) RequestOption {
	return client("WithAPIKey", func(c *requestconfig.RequestConfig) { c.APIKey = key })
}

// WithMetricsToken sets the metric source token (WT15_METRICS_TOKEN) that metric pushes send. A client option.
func WithMetricsToken(token string) RequestOption {
	return client("WithMetricsToken", func(c *requestconfig.RequestConfig) { c.MetricsToken = token })
}

// WithMetricsTokenFunc sets a function that returns the metric source token when a push is sent: it is called then, its answer kept for 300 seconds once valid
// and forgotten when the API refuses it. A client option.
func WithMetricsTokenFunc(f func(context.Context) (string, error)) RequestOption {
	return client("WithMetricsTokenFunc", func(c *requestconfig.RequestConfig) { c.MetricsTokenFunc = f })
}

// WithLogsToken sets the log source token (WT15_LOGS_TOKEN) that log pushes send. A client option.
func WithLogsToken(token string) RequestOption {
	return client("WithLogsToken", func(c *requestconfig.RequestConfig) { c.LogsToken = token })
}

// WithAPIURL sets the base URL of the /v1 API (WT15_API_URL); https, or http for localhost, 127.0.0.1 and [::1]. A client option.
func WithAPIURL(url string) RequestOption {
	return client("WithAPIURL", func(c *requestconfig.RequestConfig) { c.APIURL = url })
}

// WithIngestURL sets the base URL of the ingest endpoints (WT15_INGEST_URL), with the same rules as WithAPIURL. A client option.
func WithIngestURL(url string) RequestOption {
	return client("WithIngestURL", func(c *requestconfig.RequestConfig) { c.IngestURL = url })
}

// WithEnvironment reads the five WT15_* variables (WT15_API_KEY, WT15_METRICS_TOKEN, WT15_LOGS_TOKEN, WT15_API_URL, WT15_INGEST_URL) when the options
// are applied; an empty variable is not given, and an option after it wins. A client option.
func WithEnvironment() RequestOption {
	return client("WithEnvironment", func(c *requestconfig.RequestConfig) {
		read := func(name string) (string, bool) {
			v := os.Getenv(name)
			return v, credentials.Trim(v) != ""
		}
		if v, ok := read("WT15_API_KEY"); ok {
			c.APIKey = v
		}
		if v, ok := read("WT15_METRICS_TOKEN"); ok {
			c.MetricsToken = v
		}
		if v, ok := read("WT15_LOGS_TOKEN"); ok {
			c.LogsToken = v
		}
		if v, ok := read("WT15_API_URL"); ok {
			c.APIURL = v
		}
		if v, ok := read("WT15_INGEST_URL"); ok {
			c.IngestURL = v
		}
	})
}

// WithHTTPClient sets the *http.Client the SDK sends with. It is copied and its CheckRedirect set so that a redirect is answered, never followed; its transport,
// TLS and proxy settings stay yours. A client option.
func WithHTTPClient(h *http.Client) RequestOption {
	return client("WithHTTPClient", func(c *requestconfig.RequestConfig) { c.HTTPClient = h })
}

// WithRequestTimeout sets the time one attempt may take (default 15 seconds, above 0 and at most 300 seconds). It is a client or a call option.
func WithRequestTimeout(d time.Duration) RequestOption {
	return call("WithRequestTimeout", func(c *requestconfig.RequestConfig) {
		c.RequestTimeout = d
		c.RequestTimeoutSet = true
	})
}

// WithConnectTimeout sets the time to connect (default 2 seconds, above 0 and not above the request timeout). A client option.
func WithConnectTimeout(d time.Duration) RequestOption {
	return client("WithConnectTimeout", func(c *requestconfig.RequestConfig) {
		c.ConnectTimeout = d
		c.ConnectTimeoutSet = true
	})
}

// WithMaxRetries sets how many times a retryable call is sent again (default 2, from 0 to 10). It is a client or a call option.
func WithMaxRetries(n int) RequestOption {
	return call("WithMaxRetries", func(c *requestconfig.RequestConfig) {
		c.MaxRetries = n
		c.MaxRetriesSet = true
	})
}

// WithMaxRetryWait sets the longest wait before a retry that a call takes (default 60 seconds): a longer wait is not taken and the answer returns at once. It is a client
// or a call option.
func WithMaxRetryWait(d time.Duration) RequestOption {
	return call("WithMaxRetryWait", func(c *requestconfig.RequestConfig) { c.MaxRetryWait = d })
}

// WithLogger sets the logger the SDK's own records go to (default: discarded). Each record carries wt15_sdk=true. A client option.
func WithLogger(l *slog.Logger) RequestOption {
	return client("WithLogger", func(c *requestconfig.RequestConfig) { c.Logger = l })
}

// WithAppInfo names your application in the User-Agent, as name/version: letters, digits and ._+- only. A client option.
func WithAppInfo(nameVersion string) RequestOption {
	return client("WithAppInfo", func(c *requestconfig.RequestConfig) { c.AppInfo = nameVersion })
}

// WithFramework names an integration in the User-Agent: the name in lower case, digits and dashes, and its version. It is for WatchTower15's own integration
// modules; nothing sets it in 1.0.0. A client option.
func WithFramework(name, version string) RequestOption {
	return client("WithFramework", func(c *requestconfig.RequestConfig) {
		c.Framework = name
		c.FrameworkVersion = version
	})
}

// WithIdempotencyKey sets the Idempotency-Key of a write (1 to 255 visible ASCII characters); without it the SDK makes one per call and reuses it on every retry.
// A call option, refused on a GET.
func WithIdempotencyKey(key string) RequestOption {
	return call("WithIdempotencyKey", func(c *requestconfig.RequestConfig) { c.IdempotencyKey = key })
}

// WithResponseInto fills dst with the raw side of the call's answer, a success or an *Error alike; it is left untouched when nothing answered. A call option.
func WithResponseInto(dst *requestconfig.ResponseInfo) RequestOption {
	return call("WithResponseInto", func(c *requestconfig.RequestConfig) { c.ResponseInto = dst })
}
