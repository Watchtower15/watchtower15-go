package watchtower15

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
)

// The kinds of an *Error, matched by errors.Is: the table is gen_house.go's error_map, row for row.
var (
	// ErrAPI matches every *Error: an answer the API gave, of whatever kind.
	ErrAPI = errors.New("watchtower15: the API answered with an error")

	// ErrUnexpectedResponse matches a body that is not WatchTower15's (an edge or proxy answered) and a 3xx, which is never followed.
	ErrUnexpectedResponse = errors.New("watchtower15: unexpected response")

	// ErrInvalidRequest matches 400, and 422 other than a limit.
	ErrInvalidRequest = errors.New("watchtower15: invalid request")

	// ErrAuthentication matches 401, and 403 on the ingest endpoints.
	ErrAuthentication = errors.New("watchtower15: authentication failed")

	// ErrPaymentRequired matches 402.
	ErrPaymentRequired = errors.New("watchtower15: payment required")

	// ErrPermission matches 403 on /v1.
	ErrPermission = errors.New("watchtower15: permission denied")

	// ErrNotFound matches 404.
	ErrNotFound = errors.New("watchtower15: not found")

	// ErrPayloadTooLarge matches 413.
	ErrPayloadTooLarge = errors.New("watchtower15: payload too large")

	// ErrLimitReached matches 422 limit_reached and held_limit_reached.
	ErrLimitReached = errors.New("watchtower15: limit reached")

	// ErrDailyLimit matches 429 daily_limit_reached; it also matches ErrRateLimited.
	ErrDailyLimit = errors.New("watchtower15: daily limit reached")

	// ErrLogVolumeLimit matches the ingest 429 log_volume_limit_reached; it also matches ErrRateLimited.
	ErrLogVolumeLimit = errors.New("watchtower15: log volume limit reached")

	// ErrRateLimited matches every 429.
	ErrRateLimited = errors.New("watchtower15: rate limited")

	// ErrServiceUnavailable matches 503.
	ErrServiceUnavailable = errors.New("watchtower15: service unavailable")

	// ErrServer matches the other 5xx.
	ErrServer = errors.New("watchtower15: server error")

	// ErrWaiterTimeout matches the scan waiter running out of time.
	ErrWaiterTimeout = errors.New("watchtower15: timed out waiting")
)

// kindSentinels maps an error_map kind to the sentinels errors.Is matches for it, the most specific first.
var kindSentinels = map[string][]error{
	"unexpected_response": {ErrUnexpectedResponse},
	"invalid_request":     {ErrInvalidRequest},
	"authentication":      {ErrAuthentication},
	"payment_required":    {ErrPaymentRequired},
	"permission":          {ErrPermission},
	"not_found":           {ErrNotFound},
	"payload_too_large":   {ErrPayloadTooLarge},
	"limit_reached":       {ErrLimitReached},
	"daily_limit":         {ErrDailyLimit, ErrRateLimited},
	"log_volume_limit":    {ErrLogVolumeLimit, ErrRateLimited},
	"rate_limit":          {ErrRateLimited},
	"service_unavailable": {ErrServiceUnavailable},
	"server":              {ErrServer},
	"api":                 {},
	"waiter_timeout":      {ErrWaiterTimeout},
}

// errorMapRow is one row of the IR's error_map.
type errorMapRow struct {
	API    string  `json:"api"`
	Code   *string `json:"code"`
	Kind   string  `json:"kind"`
	Status any     `json:"status"`
}

type errorMapTable struct {
	byStatus map[string]string
	byCode   map[string]string
}

var (
	errorMapOnce  sync.Once
	errorMapCache errorMapTable
)

func errorMap() *errorMapTable {
	errorMapOnce.Do(func() {
		var doc struct {
			Rows []errorMapRow `json:"rows"`
		}
		if err := json.Unmarshal([]byte(errorMapJSON), &doc); err != nil {
			panic("watchtower15: gen_house.go's errorMapJSON does not parse: " + err.Error())
		}
		t := errorMapTable{byStatus: map[string]string{}, byCode: map[string]string{}}
		for _, r := range doc.Rows {
			status := fmt.Sprint(r.Status)
			if f, ok := r.Status.(float64); ok {
				status = strconv.Itoa(int(f))
			}
			if r.Code != nil {
				t.byCode[r.API+"|"+status+"|"+*r.Code] = r.Kind
			} else {
				t.byStatus[r.API+"|"+status] = r.Kind
			}
		}
		errorMapCache = t
	})
	return &errorMapCache
}

// kindFor is the kind of an answer by the error_map: the row of the status and code, else the row of the status, else the row of its class.
func kindFor(api string, status int, code string) string {
	t := errorMap()
	s := strconv.Itoa(status)
	if code != "" {
		if k, ok := t.byCode[api+"|"+s+"|"+code]; ok {
			return k
		}
	}
	if k, ok := t.byStatus[api+"|"+s]; ok {
		return k
	}
	switch {
	case status >= 300 && status <= 399:
		return t.byStatus[api+"|3xx"]
	case status >= 500:
		return t.byStatus[api+"|other_5xx"]
	case status >= 400:
		return t.byStatus[api+"|other_4xx"]
	}
	return "unexpected_response"
}

// The two APIs the error_map keys on.
const (
	apiV1     = "v1"
	apiIngest = "ingest"
)

// Error is an answer the API gave that is not a success: its status, its problem, the headers. errors.Is matches its kind (ErrNotFound and the like) and ErrAPI.
// Its message names the detail, the status, the code and the request id, and carries no header value and no body.
type Error struct {
	// StatusCode is the HTTP status.
	StatusCode int

	// Code is the problem's code, or the envelope's data.code.
	Code string

	// Detail is the problem's detail, or the envelope's message.
	Detail string

	// RequestID is the request id from the body, else from X-Request-Id.
	RequestID string

	// Operation is the id of the operation that failed.
	Operation string

	// Header is the answer's headers.
	Header http.Header

	// RetryAfter is the wait the server asked for, 0 when it sent none.
	RetryAfter time.Duration

	// Problem is the decoded body, nil when it was not JSON.
	Problem map[string]any

	// FieldErrors holds the problem's errors by field name.
	FieldErrors map[string][]string

	// Limit and Used are the figures of a limit_reached refusal, nil when not sent.
	Limit *int64
	Used  *int64

	// ResumesAt is when a log volume stop ends, nil when not sent.
	ResumesAt *time.Time

	// CFRay and ContentType are kept when an edge or proxy answered in WatchTower15's place.
	CFRay       string
	ContentType string

	// Scan is the last poll's scan on ErrWaiterTimeout, nil otherwise.
	Scan *ScansView

	// Partial holds what the chunks before the failing one of a push got through, nil when none did.
	Partial *IngestResult

	kind string
	msg  string
}

// Error returns the message.
func (e *Error) Error() string { return e.msg }

// Kind is the error_map kind of the answer, such as "not_found" or "rate_limit".
func (e *Error) Kind() string { return e.kind }

// Is matches ErrAPI and the sentinels of the answer's kind.
func (e *Error) Is(target error) bool {
	if target == ErrAPI {
		return true
	}
	for _, s := range kindSentinels[e.kind] {
		if s == target {
			return true
		}
	}
	return false
}

// problemShape decodes a body into an object, nil when it is not a JSON object.
func problemShape(body []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return nil
	}
	return m
}

func str(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// codeOf is the problem's code, or the envelope's data.code.
func codeOf(m map[string]any) string {
	if c := str(m, "code"); c != "" {
		return c
	}
	if d, ok := m["data"].(map[string]any); ok {
		return str(d, "code")
	}
	return ""
}

func int64Of(v any) *int64 {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return nil
	}
	n := int64(f)
	return &n
}

// retryAfter reads a Retry-After header, a number of seconds or an HTTP date, against now.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// isSuccess reports whether a 2xx answer has the success shape of its API: v1 an object with a data member, ingest an envelope whose status is success.
func isSuccess(api string, res *transport.Result) bool {
	if res.Status < 200 || res.Status > 299 {
		return false
	}
	m := problemShape(res.Body)
	if m == nil {
		return false
	}
	if api == apiIngest {
		return m["status"] == "success"
	}
	_, ok := m["data"]
	return ok
}

// newError turns an answer that is not a success into the SDK's error, by the error_map.
func newError(api, operation string, res *transport.Result, now time.Time) *Error {
	e := &Error{StatusCode: res.Status, Operation: operation, Header: res.Header.Clone(), RetryAfter: retryAfter(res.Header, now)}
	ct := res.Header.Get("Content-Type")
	cf := res.Header.Get("CF-Ray")
	headerID := res.Header.Get("X-Request-Id")
	if res.Status >= 300 && res.Status <= 399 {
		host := ""
		if loc := res.Header.Get("Location"); loc != "" {
			if u, err := url.Parse(loc); err == nil {
				host = u.Hostname()
			}
		}
		e.kind = kindFor(api, res.Status, "")
		to := ""
		if host != "" {
			to = ", to " + host
		}
		e.msg = fmt.Sprintf("watchtower15: redirect not followed (HTTP %d%s)", res.Status, to)
		e.CFRay, e.ContentType = cf, ct
		return e
	}
	body := problemShape(res.Body)
	mediaType, _, _ := mime.ParseMediaType(ct)
	isProblem := body != nil && (strings.EqualFold(mediaType, "application/problem+json") || (isString(body["code"]) && isNumber(body["status"])))
	isEnvelope := body != nil && body["status"] == "failure"
	if body == nil || (!isProblem && !isEnvelope) {
		e.kind = "unexpected_response"
		parts := fmt.Sprintf("HTTP %d", res.Status)
		if mediaType != "" {
			parts += ", " + mediaType
		}
		if cf != "" {
			parts += ", CF-Ray " + cf
		}
		e.msg = "watchtower15: an edge or proxy answered, not WatchTower15 (" + parts + ")"
		e.CFRay, e.ContentType, e.RequestID = cf, ct, headerID
		return e
	}
	e.Problem = body
	e.Code = codeOf(body)
	e.Detail = str(body, "detail")
	if e.Detail == "" {
		e.Detail = str(body, "message")
	}
	e.RequestID = str(body, "request_id")
	if e.RequestID == "" {
		e.RequestID = headerID
	}
	e.kind = kindFor(api, res.Status, e.Code)
	if errs, ok := body["errors"].(map[string]any); ok {
		e.FieldErrors = make(map[string][]string, len(errs))
		for field, v := range errs {
			switch x := v.(type) {
			case string:
				e.FieldErrors[field] = []string{x}
			case []any:
				for _, item := range x {
					if s, ok := item.(string); ok {
						e.FieldErrors[field] = append(e.FieldErrors[field], s)
					}
				}
			}
		}
	}
	e.Limit, e.Used = int64Of(body["limit"]), int64Of(body["used"])
	if d, ok := body["data"].(map[string]any); ok {
		if ms := int64Of(d["resumes_at"]); ms != nil {
			t := time.UnixMilli(*ms).UTC()
			e.ResumesAt = &t
		}
	}
	e.CFRay, e.ContentType = cf, ct
	detail := e.Detail
	if detail == "" {
		detail = "the request failed"
	}
	parts := []string{fmt.Sprintf("HTTP %d", res.Status)}
	if e.Code != "" {
		parts = append(parts, e.Code)
	}
	if e.RequestID != "" {
		parts = append(parts, "request "+e.RequestID)
	}
	e.msg = "watchtower15: " + detail + " (" + strings.Join(parts, ", ") + ")"
	return e
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}

func isNumber(v any) bool {
	_, ok := v.(float64)
	return ok
}
