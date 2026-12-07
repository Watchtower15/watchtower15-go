package watchtower15

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
)

func answer(status int, header http.Header, body string) *transport.Result {
	if header == nil {
		header = http.Header{}
	}
	return &transport.Result{Status: status, Header: header, Body: []byte(body)}
}

func problem(status int, code, detail string) string {
	b, _ := json.Marshal(map[string]any{"status": status, "code": code, "detail": detail, "request_id": "req-1"})
	return string(b)
}

var kindSentinelsExpected = map[string]error{
	"invalid_request": ErrInvalidRequest, "authentication": ErrAuthentication, "payment_required": ErrPaymentRequired, "permission": ErrPermission, "not_found": ErrNotFound,
	"payload_too_large": ErrPayloadTooLarge, "limit_reached": ErrLimitReached, "daily_limit": ErrDailyLimit, "log_volume_limit": ErrLogVolumeLimit, "rate_limit": ErrRateLimited,
	"service_unavailable": ErrServiceUnavailable, "server": ErrServer, "unexpected_response": ErrUnexpectedResponse,
}

// C10: the error_map, row for row, for /v1 and ingest.
func TestC10EveryRowOfTheErrorMap(t *testing.T) {
	var doc struct {
		Rows []errorMapRow `json:"rows"`
	}
	if err := json.Unmarshal([]byte(errorMapJSON), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rows) < 30 {
		t.Fatalf("the table has %d rows", len(doc.Rows))
	}
	now := time.Unix(1_800_000_000, 0)
	for _, row := range doc.Rows {
		status, code := 0, ""
		if row.Code != nil {
			code = *row.Code
		}
		switch s := row.Status.(type) {
		case float64:
			status = int(s)
		case string:
			switch s {
			case "3xx":
				status = 302
			case "other_5xx":
				status = 500
			case "other_4xx":
				status = 409
			case "not_json":
				status = 200
			case "no_answer":
				continue
			default:
				t.Fatalf("unknown status row %q", s)
			}
		}
		var res *transport.Result
		switch {
		case status == 302:
			res = answer(302, http.Header{"Location": {"https://evil.example/path?secret=1"}}, "")
		case row.Status == "not_json":
			res = answer(200, http.Header{"Content-Type": {"text/html; charset=utf-8"}, "Cf-Ray": {"abc123-LHR"}}, "<html>blocked</html>")
		default:
			body := problem(status, code, "the detail")
			if row.API == apiIngest {
				data := map[string]any{}
				if code != "" {
					data["code"] = code
				}
				b, _ := json.Marshal(map[string]any{"status": "failure", "message": "the detail", "data": data})
				body = string(b)
			}
			res = answer(status, http.Header{"X-Request-Id": {"hdr-1"}}, body)
		}
		e := newError(row.API, "op.test", res, now)
		if e.Kind() != row.Kind {
			t.Errorf("%s %v %q: kind %q, want %q", row.API, row.Status, code, e.Kind(), row.Kind)
			continue
		}
		if want := kindSentinelsExpected[row.Kind]; want != nil && !errors.Is(e, want) {
			t.Errorf("%s %v %q: errors.Is(%v) is false", row.API, row.Status, code, want)
		}
		if row.Kind == "daily_limit" || row.Kind == "log_volume_limit" {
			if !errors.Is(e, ErrRateLimited) {
				t.Errorf("%s: the %s kind is not also ErrRateLimited", row.API, row.Kind)
			}
		}
		if row.Kind != "rate_limit" && row.Kind != "daily_limit" && row.Kind != "log_volume_limit" && errors.Is(e, ErrRateLimited) {
			t.Errorf("%s %v: %s matches ErrRateLimited", row.API, row.Status, row.Kind)
		}
		if !errors.Is(e, ErrAPI) || e.StatusCode != res.Status || e.Operation != "op.test" {
			t.Errorf("%s %v: %+v", row.API, row.Status, e)
		}
		if strings.Contains(e.Error(), "secret=1") || strings.Contains(e.Error(), "/path") {
			t.Errorf("a redirect's message carries more than the Location host: %v", e)
		}
		if row.Status == "3xx" && !strings.Contains(e.Error(), "to evil.example)") {
			t.Errorf("the redirect message does not name the host: %v", e)
		}
		if row.Kind == "unexpected_response" && row.Status == "not_json" && (e.CFRay != "abc123-LHR" || !strings.Contains(e.ContentType, "text/html") || !strings.Contains(e.Error(), "CF-Ray abc123-LHR")) {
			t.Errorf("an edge answer: %+v", e)
		}
		if code != "" && row.API == apiV1 && row.Kind != "unexpected_response" && e.Code != code {
			t.Errorf("code %q read as %q", code, e.Code)
		}
	}
	if kindFor(apiV1, 408, "") != "api" || errors.Is(newError(apiV1, "o", answer(409, nil, problem(409, "conflict", "x")), now), ErrNotFound) {
		t.Error("any other 4xx has the api kind and no other")
	}
	if got := newError(apiV1, "o", answer(500, nil, "not json"), now); !errors.Is(got, ErrUnexpectedResponse) {
		t.Error("a 500 with a body that is not WatchTower15's is an unexpected response")
	}
}

// C11: request ids, retry-after, field errors, limits, the log volume stop.
func TestC11ProblemAndEnvelopeFields(t *testing.T) {
	now := time.Date(2026, 10, 21, 7, 0, 0, 0, time.UTC)
	e := newError(apiV1, "op", answer(429, http.Header{"Retry-After": {"2"}, "X-Request-Id": {"hdr-9"}}, `{"status":429,"code":"rate_limited","detail":"slow down","request_id":"body-9"}`), now)
	if e.RequestID != "body-9" || e.RetryAfter != 2*time.Second || e.Code != "rate_limited" || e.Detail != "slow down" {
		t.Fatalf("%+v", e)
	}
	if want := "watchtower15: slow down (HTTP 429, rate_limited, request body-9)"; e.Error() != want {
		t.Fatalf("message %q", e.Error())
	}
	e = newError(apiV1, "op", answer(404, http.Header{"X-Request-Id": {"hdr-9"}}, `{"status":404,"code":"not_found","detail":"no such server"}`), now)
	if e.RequestID != "hdr-9" {
		t.Fatalf("the header's request id: %q", e.RequestID)
	}
	e = newError(apiV1, "op", answer(429, http.Header{"Retry-After": {"Wed, 21 Oct 2026 07:00:30 GMT"}}, problem(429, "x", "d")), now)
	if e.RetryAfter != 30*time.Second {
		t.Fatalf("a Retry-After date: %v", e.RetryAfter)
	}
	e = newError(apiV1, "op", answer(429, http.Header{"Retry-After": {"Wed, 21 Oct 2026 06:00:00 GMT"}}, problem(429, "x", "d")), now)
	if e.RetryAfter != 0 {
		t.Fatalf("a Retry-After date in the past: %v", e.RetryAfter)
	}
	e = newError(apiV1, "op", answer(422, nil, `{"status":422,"code":"limit_reached","detail":"too many","limit":10,"used":10,"errors":{"name":["is taken","too long"],"other":"bad"}}`), now)
	if e.Limit == nil || *e.Limit != 10 || e.Used == nil || *e.Used != 10 || !errors.Is(e, ErrLimitReached) {
		t.Fatalf("limit and used: %+v", e)
	}
	if got := e.FieldErrors["name"]; len(got) != 2 || got[0] != "is taken" || e.FieldErrors["other"][0] != "bad" {
		t.Fatalf("field errors: %v", e.FieldErrors)
	}
	if e.Problem["detail"] != "too many" {
		t.Fatalf("problem: %v", e.Problem)
	}
	ms := int64(1_800_003_600_000)
	body, _ := json.Marshal(map[string]any{"status": "failure", "message": "volume", "data": map[string]any{"code": "log_volume_limit_reached", "resumes_at": ms}})
	e = newError(apiIngest, "ingest.logs.push", answer(429, http.Header{"Retry-After": {"120"}}, string(body)), now)
	if !errors.Is(e, ErrLogVolumeLimit) || !errors.Is(e, ErrRateLimited) || e.ResumesAt == nil || e.ResumesAt.UnixMilli() != ms || e.RetryAfter != 120*time.Second {
		t.Fatalf("%+v", e)
	}
	if e.Code != "log_volume_limit_reached" || e.Detail != "volume" {
		t.Fatalf("envelope: %+v", e)
	}
	// a v1 answer is a success only with a data member; ingest only with status success
	if !isSuccess(apiV1, answer(200, nil, `{"data":null}`)) || isSuccess(apiV1, answer(200, nil, `{"status":"success"}`)) || isSuccess(apiV1, answer(500, nil, `{"data":1}`)) {
		t.Error("v1 success shape")
	}
	if !isSuccess(apiIngest, answer(200, nil, `{"status":"success","data":{}}`)) || isSuccess(apiIngest, answer(200, nil, `{"data":{}}`)) {
		t.Error("ingest success shape")
	}
	if !errors.Is(&InvalidPayloadError{Index: 3, Reason: "too big"}, ErrInvalidPayload) || (&InvalidPayloadError{Index: 3, Reason: "too big"}).Error() != "watchtower15: item 3: too big" {
		t.Error("InvalidPayloadError")
	}
}
