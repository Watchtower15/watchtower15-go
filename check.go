package watchtower15

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

// CheckOptions says what Client.Check does.
type CheckOptions struct {
	// Reachability checks that WatchTower15's two hosts answer, with no credential: two unauthenticated GETs, which tell WatchTower15 from an edge or proxy that
	// answered in its place. Without it, Check calls with each credential the client holds.
	Reachability bool
}

// CheckResult is the outcome of one check.
type CheckResult struct {
	// Name is api_key, metrics_token, logs_token, api or ingest.
	Name string `json:"name"`

	// Label is the name as a person reads it.
	Label string `json:"label"`

	// Status is ok, not_checked_remotely, not_reached, proxy, refused or failed.
	Status string `json:"status"`

	// Text says what the check found.
	Text string `json:"text"`
}

// CheckReport is what Client.Check found: the key's name, scopes, organisation and expiry; the metric source's metrics and cap; the logs token by format only; the
// clock skew against the server's Date; or, with Reachability, whether each host answered.
type CheckReport struct {
	// OK is true when no check failed.
	OK bool `json:"ok"`

	// Checks are the checks made, in order.
	Checks []CheckResult `json:"checks"`
}

const logsTokenNote = "format valid; not checked remotely: log ingest has no read-only call, and a test push would store a line and mark the source as receiving"

// Check checks the client's configuration against WatchTower15: each credential it holds, or with CheckOptions.Reachability the two hosts. It returns a *ConfigError when
// there is nothing to check. A check that fails is in the report; the error is not used for it.
func (c *Client) Check(ctx context.Context, o CheckOptions) (*CheckReport, error) {
	if o.Reachability {
		return c.checkReachability(ctx), nil
	}
	s := c.core.secrets
	hasKey, hasMetrics, hasLogs := s.apiKey != "", s.metricsToken != "" || s.metricsFunc != nil, s.logsToken != ""
	if !hasKey && !hasMetrics && !hasLogs {
		return nil, configError("", "", "nothing is configured: give option.WithAPIKey, option.WithMetricsToken or option.WithLogsToken, or set WT15_API_KEY, WT15_METRICS_TOKEN or WT15_LOGS_TOKEN")
	}
	var checks []CheckResult
	if hasKey {
		checks = append(checks, c.runCheck("api_key", "API key", func(info *ResponseInfo) (string, error) {
			me, err := c.Me(ctx, option.WithResponseInto(info))
			if err != nil {
				return "", err
			}
			expires := "never"
			if !me.Key.ExpiresAt.IsZero() {
				expires = me.Key.ExpiresAt.UTC().Format("2006-01-02")
			}
			return fmt.Sprintf("key %q, scopes [%s], organisation %q, expires %s", me.Key.Name, strings.Join(me.Key.Scopes, ", "), me.Organisation.Name, expires), nil
		}))
	}
	if hasMetrics {
		checks = append(checks, c.runCheck("metrics_token", "Metrics token", func(info *ResponseInfo) (string, error) {
			listing, err := c.Ingest.Metrics.List(ctx, option.WithResponseInto(info))
			if err != nil {
				return "", err
			}
			byStatus := map[string]int{}
			for _, m := range listing.Metrics {
				byStatus[m.Status]++
			}
			statuses := make([]string, 0, len(byStatus))
			for st := range byStatus {
				statuses = append(statuses, st)
			}
			sort.Strings(statuses)
			parts := make([]string, 0, len(statuses))
			for _, st := range statuses {
				parts = append(parts, strconv.Itoa(byStatus[st])+" "+st)
			}
			summary := "none"
			if len(parts) > 0 {
				summary = strings.Join(parts, ", ")
			}
			return fmt.Sprintf("metrics: %s; %d of %d used", summary, listing.Limits.Used, listing.Limits.MaxMetrics), nil
		}))
	}
	if hasLogs {
		checks = append(checks, CheckResult{Name: "logs_token", Label: "Logs token", Status: "not_checked_remotely", Text: logsTokenNote})
	}
	return finishReport(checks), nil
}

func finishReport(checks []CheckResult) *CheckReport {
	ok := true
	for _, ck := range checks {
		if ck.Status != "ok" && ck.Status != "not_checked_remotely" {
			ok = false
		}
	}
	return &CheckReport{OK: ok, Checks: checks}
}

// runCheck runs one call and turns its outcome into a result, adding the clock skew against the answer's Date header.
func (c *Client) runCheck(name, label string, call func(*ResponseInfo) (string, error)) CheckResult {
	var info ResponseInfo
	text, err := call(&info)
	if err == nil {
		if skew, ok := c.skew(info); ok {
			text += fmt.Sprintf("; clock skew %d s", skew)
		}
		return CheckResult{Name: name, Label: label, Status: "ok", Text: text}
	}
	var conn *ConnectionError
	var api *Error
	switch {
	case errors.As(err, &conn):
		return CheckResult{Name: name, Label: label, Status: "not_reached", Text: fmt.Sprintf("not reached (%s): %s", reasonOf(conn), conn.Error())}
	case errors.As(err, &api) && errors.Is(err, ErrUnexpectedResponse):
		ray := ""
		if api.CFRay != "" {
			ray = ", CF-Ray " + api.CFRay
		}
		return CheckResult{Name: name, Label: label, Status: "proxy", Text: fmt.Sprintf("an edge or proxy answered (%d%s)", api.StatusCode, ray)}
	case errors.As(err, &api):
		text := fmt.Sprintf("refused by WatchTower15 (%d)", api.StatusCode)
		if api.Code != "" {
			text += " " + api.Code
		}
		if api.RequestID != "" {
			text += ", request " + api.RequestID
		}
		return CheckResult{Name: name, Label: label, Status: "refused", Text: text}
	}
	return CheckResult{Name: name, Label: label, Status: "failed", Text: fmt.Sprintf("failed: %T", err)}
}

// skew is how far the client's clock is from the answer's Date header, in whole seconds.
func (c *Client) skew(info ResponseInfo) (int64, bool) {
	date := info.Header.Get("Date")
	if date == "" {
		return 0, false
	}
	at, err := http.ParseTime(date)
	if err != nil {
		return 0, false
	}
	d := c.core.clock.Now().Sub(at)
	if d < 0 {
		d = -d
	}
	return int64(d / time.Second), true
}

// reasonOf names why a connection failed, in a word.
func reasonOf(ce *ConnectionError) string {
	var dns *net.DNSError
	var tlsErr *tls.CertificateVerificationError
	switch {
	case errors.Is(ce, context.DeadlineExceeded):
		return "timeout"
	case errors.As(ce, &dns):
		return "dns"
	case errors.Is(ce, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(ce, &tlsErr):
		return "tls"
	}
	return "connection"
}

// checkReachability makes two unauthenticated GETs: WatchTower15 answers an unauthenticated call with a JSON 401 or 403, which an edge or proxy in its place does not.
func (c *Client) checkReachability(ctx context.Context) *CheckReport {
	targets := []struct{ name, label, url string }{
		{"api", "API", c.core.apiURL + "/me"},
		{"ingest", "Ingest", c.core.ingestURL + pathMetrics},
	}
	checks := make([]CheckResult, 0, len(targets))
	for _, tg := range targets {
		host := ""
		if u, err := url.Parse(tg.url); err == nil {
			host = u.Hostname()
		}
		res, err := c.core.attempt(ctx, &request{op: "cli.reachability." + tg.name, method: http.MethodGet, url: tg.url}, "", c.core.timeout)
		if err != nil {
			var conn *ConnectionError
			if errors.As(err, &conn) {
				checks = append(checks, CheckResult{Name: tg.name, Label: tg.label, Status: "not_reached", Text: fmt.Sprintf("not reached (%s): %s", reasonOf(conn), host)})
				continue
			}
			checks = append(checks, CheckResult{Name: tg.name, Label: tg.label, Status: "failed", Text: fmt.Sprintf("failed: %T", err)})
			continue
		}
		if (res.Status == 401 || res.Status == 403) && problemShape(res.Body) != nil {
			checks = append(checks, CheckResult{Name: tg.name, Label: tg.label, Status: "ok", Text: fmt.Sprintf("reached WatchTower15 (%s, HTTP %d)", host, res.Status)})
			continue
		}
		ct := res.Header.Get("Content-Type")
		if ct == "" {
			ct = "no content type"
		}
		ray := ""
		if r := res.Header.Get("CF-Ray"); r != "" {
			ray = ", CF-Ray " + r
		}
		checks = append(checks, CheckResult{Name: tg.name, Label: tg.label, Status: "proxy", Text: fmt.Sprintf("an edge or proxy answered (%s, HTTP %d, %s%s)", host, res.Status, ct, ray)})
	}
	return finishReport(checks)
}
