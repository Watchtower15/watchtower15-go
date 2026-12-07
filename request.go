package watchtower15

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/query"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// RawEnvelope is the envelope of an answer read by Client.Request, its members as the bytes received.
type RawEnvelope struct {
	// Data is the envelope's data; null for a 204.
	Data json.RawMessage

	// NextCursor is next_cursor, nil when the answer had none.
	NextCursor json.RawMessage

	// CurrentPage, PerPage and LastPage are a page list's current_page, per_page and last_page, nil when the answer had none.
	CurrentPage json.RawMessage
	PerPage     json.RawMessage
	LastPage    json.RawMessage

	// Total is total, nil when the answer had none.
	Total json.RawMessage

	// Meta is meta, nil when the answer had none.
	Meta json.RawMessage
}

var (
	placeholder   = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
	controlOrDEL  = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	requestMethod = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
)

// Request calls an operation newer than the installed SDK, with the same credentials, retries, errors and options. method is GET, POST, PUT, PATCH or DELETE; path
// is relative to /v1 (/servers/{server_uuid}/ports), its {placeholders} filled from params (a string or an integer, removed from params once used); what is left of
// params goes to the query of a GET or a DELETE, and to a JSON body of any other method when any remains. A POST, a PUT and a DELETE carry one Idempotency-Key, the
// caller's or a UUIDv4 kept across the retries, and are retried as keyed writes; a PATCH has no key, a key given to it is refused, and it is retried only when it was
// never sent. A 204 is a success for every method and answers a null Data. Every refusal is a *ConfigError naming the argument, before anything is sent.
func (c *Client) Request(ctx context.Context, method, path string, params map[string]any, opts ...option.RequestOption) (*RawEnvelope, error) {
	verb := strings.ToUpper(method)
	if !requestMethod[verb] {
		return nil, configError("", "", "the method must be one of GET, POST, PUT, PATCH, DELETE, not "+strconv.Quote(method))
	}
	lower := strings.ToLower(path)
	if path == "" || path[0] != '/' || strings.Contains(path, "://") || strings.Contains(path, "..") || strings.ContainsAny(path, "?#") ||
		strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || controlOrDEL.MatchString(path) {
		return nil, configError("", "", `the path must be a path under /v1 that starts with "/" and holds no scheme, "..", "?", "#", encoded dots or slashes, or control characters`)
	}
	if _, err := c.core.credential(ctx, credentials.KindAPIKey); err != nil {
		return nil, err
	}
	settings, err := c.core.settings(opts)
	if err != nil {
		return nil, err
	}
	rest := make(map[string]any, len(params))
	for k, v := range params {
		rest[k] = v
	}
	var fillErr *ConfigError
	filled := placeholder.ReplaceAllStringFunc(path, func(m string) string {
		name := m[1 : len(m)-1]
		value, ok := placeholderValue(rest[name])
		if !ok || value == "" {
			if fillErr == nil {
				fillErr = configError("", "", "the path has the placeholder {"+name+"}, which has no value (a string or an integer) in params["+strconv.Quote(name)+"]")
			}
			return m
		}
		delete(rest, name)
		return query.Escape(value)
	})
	if fillErr != nil {
		return nil, fillErr
	}
	if strings.ContainsAny(filled, "{}") {
		return nil, configError("", "", "the path has a placeholder that cannot be filled")
	}
	op := "request:" + verb + " " + path
	header := http.Header{}
	keyed := verb == "POST" || verb == "PUT" || verb == "DELETE"
	if keyed {
		key := settings.idempotencyKey
		if key == "" {
			if key, err = newUUID(); err != nil {
				return nil, err
			}
		}
		header.Set("Idempotency-Key", key)
	} else if settings.idempotencyKey != "" {
		return nil, configError("WithIdempotencyKey", "", "option.WithIdempotencyKey (idempotency_key) is refused on a "+verb+": only a POST, a PUT and a DELETE are keyed")
	}
	policy := policyConnectOnly
	switch {
	case verb == "GET":
		policy = policyRead
	case keyed:
		policy = policyIdempotentWrite
	}
	url := c.core.apiURL + filled
	var body []byte
	if verb == "GET" || verb == "DELETE" {
		pairs := make([]query.Pair, 0, len(rest))
		for name, v := range rest {
			values, list, qerr := queryValues(reflect.ValueOf(v))
			if qerr != nil {
				return nil, configError("", "", "the parameter "+name+": "+qerr.Error())
			}
			if values != nil {
				pairs = append(pairs, query.Pair{Name: name, Values: values, List: list})
			}
		}
		if q := query.Encode(pairs); q != "" {
			url += "?" + q
		}
	} else if len(rest) > 0 {
		if body, err = json.Marshal(rest); err != nil {
			return nil, configError("", "", "the parameters do not encode: "+err.Error())
		}
		header.Set("Content-Type", "application/json")
	}
	res, _, err := c.core.send(ctx, &sendSpec{api: apiV1, op: op, method: verb, url: url, credential: credentials.KindAPIKey, policy: policy, header: header, body: body, empty: true, settings: settings})
	if err != nil {
		return nil, err
	}
	if res.Status == http.StatusNoContent && len(res.Body) == 0 {
		return &RawEnvelope{Data: json.RawMessage("null")}, nil
	}
	var env struct {
		Data        json.RawMessage `json:"data"`
		NextCursor  json.RawMessage `json:"next_cursor"`
		CurrentPage json.RawMessage `json:"current_page"`
		PerPage     json.RawMessage `json:"per_page"`
		LastPage    json.RawMessage `json:"last_page"`
		Total       json.RawMessage `json:"total"`
		Meta        json.RawMessage `json:"meta"`
	}
	if err := json.Unmarshal(res.Body, &env); err != nil {
		return nil, unexpected(op, res.Status, "the answer does not decode: "+err.Error())
	}
	return &RawEnvelope{Data: env.Data, NextCursor: env.NextCursor, CurrentPage: env.CurrentPage, PerPage: env.PerPage, LastPage: env.LastPage, Total: env.Total, Meta: env.Meta}, nil
}

// placeholderValue is the text of a placeholder's value: a string or an integer, never a bool or anything else.
func placeholderValue(v any) (string, bool) {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return "", false
	}
	switch rv.Kind() {
	case reflect.String:
		return rv.String(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(rv.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(rv.Uint(), 10), true
	}
	return "", false
}
