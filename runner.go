package watchtower15

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/credentials"
	"github.com/watchtower15/watchtower15-go/v2/internal/query"
	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/v2/internal/transport"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

// runner executes an operation of the table for the client that owns it.
type runner struct {
	core *core
}

// newRequestConfig is the configuration a client starts from: nothing given.
func newRequestConfig() *requestconfig.RequestConfig { return &requestconfig.RequestConfig{} }

// newUUID makes a version 4 UUID, the Idempotency-Key a write is sent with when the caller gave none.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// expand fills a path template's {placeholders} with the values, in order, each percent-encoded; an empty value is refused, naming the parameter.
func expand(tmpl string, names, values []string) (string, error) {
	if len(names) != len(values) {
		return "", configError("", "", fmt.Sprintf("the path %s takes %d value(s), %d given", tmpl, len(names), len(values)))
	}
	path := tmpl
	for i, n := range names {
		if values[i] == "" {
			return "", configError("", "", "the path parameter "+n+" must not be empty")
		}
		path = strings.ReplaceAll(path, "{"+n+"}", query.Escape(values[i]))
	}
	return path, nil
}

// exec sends the operation of the table with the given path values, params and options and answers the raw result.
func (r *runner) exec(ctx context.Context, op string, pathValues []string, params any, opts []option.RequestOption) (*transport.Result, ResponseInfo, *operationSpec, error) {
	spec, ok := operationTable[op]
	if !ok {
		return nil, ResponseInfo{}, nil, configError("", "", "the operation "+op+" is not in the SDK's table")
	}
	settings, err := r.core.settings(opts)
	if err != nil {
		return nil, ResponseInfo{}, nil, err
	}
	path, err := expand(spec.path, spec.pathParams, pathValues)
	if err != nil {
		return nil, ResponseInfo{}, nil, err
	}
	pairs, err := queryPairs(params)
	if err != nil {
		return nil, ResponseInfo{}, nil, err
	}
	url := r.core.apiURL + path
	if q := query.Encode(pairs); q != "" {
		url += "?" + q
	}
	header := http.Header{}
	var body []byte
	if spec.hasBody {
		body, err = encodeBody(params)
		if err != nil {
			return nil, ResponseInfo{}, nil, err
		}
		header.Set("Content-Type", "application/json")
	}
	if spec.method != http.MethodGet {
		key := settings.idempotencyKey
		if key == "" {
			if key, err = newUUID(); err != nil {
				return nil, ResponseInfo{}, nil, fmt.Errorf("watchtower15: making an idempotency key: %w", err)
			}
		}
		header.Set("Idempotency-Key", key)
	} else if settings.idempotencyKey != "" {
		return nil, ResponseInfo{}, nil, configError("WithIdempotencyKey", "", "option.WithIdempotencyKey (idempotency_key) is refused on a GET: only a write is keyed")
	}
	res, info, err := r.core.send(ctx, &sendSpec{api: apiV1, op: op, method: spec.method, url: url, credential: credentials.KindAPIKey, policy: spec.retryPolicy,
		header: header, body: body, empty: spec.shape == "empty", settings: settings})
	if err != nil {
		return nil, info, &spec, err
	}
	return res, info, &spec, nil
}

// encodeBody writes the Params as the request's JSON body: a nil params, or one with no field given, is {}.
func encodeBody(params any) ([]byte, error) {
	v := reflect.ValueOf(params)
	if !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(params)
	if err != nil {
		return nil, configError("", "", "the parameters do not encode: "+err.Error())
	}
	return b, nil
}

// unexpected is the error of an answer that is a success by status and shape but does not hold what the operation promises.
func unexpected(op string, status int, why string) *Error {
	return &Error{StatusCode: status, Operation: op, kind: "unexpected_response", msg: "watchtower15: " + op + ": " + why}
}

// decodeData decodes the envelope's data member into R; a missing or null data, or one that does not decode, is an unexpected response.
func decodeData[R any](op string, res *transport.Result) (R, error) {
	var zero R
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(res.Body, &env); err != nil {
		return zero, unexpected(op, res.Status, "the answer does not decode: "+err.Error())
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return zero, unexpected(op, res.Status, "the answer holds no data")
	}
	var out R
	if err := json.Unmarshal(env.Data, &out); err != nil {
		return zero, unexpected(op, res.Status, "the answer does not decode: "+err.Error())
	}
	return out, nil
}

func call[R any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (R, error) {
	var zero R
	res, _, _, err := r.exec(ctx, op, path, params, opts)
	if err != nil {
		return zero, err
	}
	return decodeData[R](op, res)
}

func callEmpty(ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) error {
	res, _, _, err := r.exec(ctx, op, path, params, opts)
	if err != nil {
		return err
	}
	if res.Status != http.StatusNoContent || len(res.Body) != 0 {
		return unexpected(op, res.Status, fmt.Sprintf("an empty answer was expected (HTTP %d)", res.Status))
	}
	return nil
}

// paging is what a page's envelope says about the pages: the next cursor of a time list, the page fields of a page list (WT15-API-00031 D8), the total.
type paging struct {
	cursor                 string
	current, perPage, last *int64
	total                  *int64
}

// nextPage is the number of the page after this one on a page list (0 when the answer named no current page).
func (pg paging) nextPage() int64 {
	if pg.current == nil {
		return 0
	}
	return *pg.current + 1
}

// readPage decodes a page's envelope into its items, its paging fields and total, and the raw meta.
func readPage[T any](op string, res *transport.Result) (items []T, pg paging, meta json.RawMessage, err error) {
	var env struct {
		Data        []json.RawMessage `json:"data"`
		NextCursor  *string           `json:"next_cursor"`
		CurrentPage *int64            `json:"current_page"`
		PerPage     *int64            `json:"per_page"`
		LastPage    *int64            `json:"last_page"`
		Total       *int64            `json:"total"`
		Meta        json.RawMessage   `json:"meta"`
	}
	if err := json.Unmarshal(res.Body, &env); err != nil {
		return nil, paging{}, nil, unexpected(op, res.Status, "the answer does not decode: "+err.Error())
	}
	items = make([]T, 0, len(env.Data))
	for i, raw := range env.Data {
		var item T
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, paging{}, nil, unexpected(op, res.Status, fmt.Sprintf("item %d does not decode: %v", i, err))
		}
		items = append(items, item)
	}
	pg = paging{current: env.CurrentPage, perPage: env.PerPage, last: env.LastPage, total: env.Total}
	if env.NextCursor != nil {
		pg.cursor = *env.NextCursor
	}
	return items, pg, env.Meta, nil
}

// callMaxWait is the longest wait a call takes before a retry or a next page: its own option, else the client's, else the default (zero).
func callMaxWait(c *core, opts []option.RequestOption) time.Duration {
	s, err := c.settings(opts)
	if err != nil {
		return 0
	}
	return s.maxRetryWait
}

func callPage[T any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (*Page[T], error) {
	res, info, _, err := r.exec(ctx, op, path, params, opts)
	if err != nil {
		return nil, err
	}
	items, pg, _, err := readPage[T](op, res)
	if err != nil {
		return nil, err
	}
	page := &Page[T]{Data: items, NextCursor: pg.cursor, CurrentPage: pg.current, PerPage: pg.perPage, LastPage: pg.last, Total: pg.total, Info: info}
	page.next = func(ctx context.Context) (*Page[T], error) {
		if err := r.core.pace(ctx, op, info, callMaxWait(r.core, opts)); err != nil {
			return nil, err
		}
		again, err := withNext(params, pg.cursor, pg.nextPage())
		if err != nil {
			return nil, err
		}
		return callPage[T](ctx, r, op, path, again, opts)
	}
	return page, nil
}

func callMetaPage[T, M any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (*MetaPage[T, M], error) {
	res, info, _, err := r.exec(ctx, op, path, params, opts)
	if err != nil {
		return nil, err
	}
	items, pg, rawMeta, err := readPage[T](op, res)
	if err != nil {
		return nil, err
	}
	page := &MetaPage[T, M]{Data: items, NextCursor: pg.cursor, CurrentPage: pg.current, PerPage: pg.perPage, LastPage: pg.last, Total: pg.total, Info: info}
	if len(rawMeta) > 0 && string(rawMeta) != "null" {
		var m M
		if err := json.Unmarshal(rawMeta, &m); err != nil {
			return nil, unexpected(op, res.Status, "the meta does not decode: "+err.Error())
		}
		page.Meta = &m
	}
	page.next = func(ctx context.Context) (*MetaPage[T, M], error) {
		if err := r.core.pace(ctx, op, info, callMaxWait(r.core, opts)); err != nil {
			return nil, err
		}
		again, err := withNext(params, pg.cursor, pg.nextPage())
		if err != nil {
			return nil, err
		}
		return callMetaPage[T, M](ctx, r, op, path, again, opts)
	}
	return page, nil
}

// all walks every item of every page, fetching the next page only when the last is used up, with the pacing of GetNextPage; an error is yielded once and ends the walk.
func all[T any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		page, err := callPage[T](ctx, r, op, path, params, opts)
		for {
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range page.Data {
				if !yield(item, nil) {
					return
				}
			}
			if !page.HasNextPage() {
				return
			}
			page, err = page.GetNextPage(ctx)
		}
	}
}
