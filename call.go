package watchtower15

import (
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// callSettings is what a call resolves from the client's bounds and its own options.
type callSettings struct {
	timeout        time.Duration
	retries        int
	maxRetryWait   time.Duration
	idempotencyKey string
	into           *ResponseInfo
}

// settings applies a call's options over the client's bounds. An option only a client takes is refused, naming it, before anything is sent.
func (c *core) settings(opts []option.RequestOption) (*callSettings, error) {
	return c.settingsFor(opts, true)
}

// settingsFor is settings, with the idempotency key checked as D12 says (1 to 255 visible ASCII, a *ConfigError) or left as given for the ingest publishers, which
// check it by their own rule (1 to 100 characters, no space, an *InvalidPayloadError).
func (c *core) settingsFor(opts []option.RequestOption, checkKey bool) (*callSettings, error) {
	s := &callSettings{timeout: c.timeout, retries: c.maxRetries, maxRetryWait: c.maxRetryWait}
	if len(opts) == 0 {
		return s, nil
	}
	cfg := &requestconfig.RequestConfig{}
	for _, o := range opts {
		if o.ClientOnly() {
			return nil, configError(o.Name(), "", "option."+o.Name()+" is a client option: give it to NewClient, not to a call")
		}
		if err := o.Apply(cfg); err != nil {
			return nil, err
		}
	}
	h := house()
	if cfg.RequestTimeoutSet {
		if cfg.RequestTimeout <= 0 || cfg.RequestTimeout > seconds(h.Client.Bounds.Timeout.Max) {
			return nil, configError("WithRequestTimeout", "", "the request timeout must be above 0 and at most "+itoa(int(h.Client.Bounds.Timeout.Max))+" seconds")
		}
		s.timeout = cfg.RequestTimeout
	}
	if cfg.MaxRetriesSet {
		if cfg.MaxRetries < h.Client.Bounds.MaxRetries.Min || cfg.MaxRetries > h.Client.Bounds.MaxRetries.Max {
			return nil, configError("WithMaxRetries", "", "the maximum retries must be between "+itoa(h.Client.Bounds.MaxRetries.Min)+" and "+itoa(h.Client.Bounds.MaxRetries.Max))
		}
		s.retries = cfg.MaxRetries
	}
	if cfg.IdempotencyKey != "" {
		if checkKey && !visibleASCII(cfg.IdempotencyKey, 255) {
			return nil, configError("WithIdempotencyKey", "", "the idempotency key (idempotency_key) must be 1 to 255 visible ASCII characters")
		}
		s.idempotencyKey = cfg.IdempotencyKey
	}
	s.into = cfg.ResponseInto
	if cfg.MaxRetryWait > 0 {
		s.maxRetryWait = cfg.MaxRetryWait
	}
	return s, nil
}

// visibleASCII reports whether v is 1 to limit characters, each between '!' and '~'.
func visibleASCII(v string, limit int) bool {
	if len(v) == 0 || len(v) > limit {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}
