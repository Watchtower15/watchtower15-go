package watchtower15

import (
	"context"
	"errors"
	"math"
	"reflect"
	"time"
)

// ErrNoNextPage is what GetNextPage returns when the page it is called on is the last.
var ErrNoNextPage = errors.New("watchtower15: there is no next page")

// Page is one page of a list: its items, the cursor of the next page, the total when the call asked for it, and the raw side of the answer. GetNextPage fetches the
// next page; the …All method of the operation walks every item lazily instead.
type Page[T any] struct {
	// Data is the page's items.
	Data []T

	// NextCursor is the cursor of the next page, empty when there is none.
	NextCursor string

	// Total is the total count when the call asked for it (include_total), nil otherwise.
	Total *int64

	// Info is the raw side of the answer.
	Info ResponseInfo

	next func(ctx context.Context) (*Page[T], error)
}

// HasNextPage reports whether another page follows.
func (p *Page[T]) HasNextPage() bool { return p != nil && p.NextCursor != "" }

// GetNextPage fetches the next page, first waiting for a spent rate limit to reset when that is close enough (within 60 seconds), else returning an *Error of kind
// ErrRateLimited without sending anything. On the last page it returns ErrNoNextPage.
func (p *Page[T]) GetNextPage(ctx context.Context) (*Page[T], error) {
	if !p.HasNextPage() || p.next == nil {
		return nil, ErrNoNextPage
	}
	return p.next(ctx)
}

// MetaPage is a page whose envelope also carries meta, typed by the operation.
type MetaPage[T, M any] struct {
	// Data is the page's items.
	Data []T

	// NextCursor is the cursor of the next page, empty when there is none.
	NextCursor string

	// Total is the total count when the call asked for it, nil otherwise.
	Total *int64

	// Meta is the envelope's meta, nil when it carried none.
	Meta *M

	// Info is the raw side of the answer.
	Info ResponseInfo

	next func(ctx context.Context) (*MetaPage[T, M], error)
}

// HasNextPage reports whether another page follows.
func (p *MetaPage[T, M]) HasNextPage() bool { return p != nil && p.NextCursor != "" }

// GetNextPage fetches the next page, with the pacing of Page.GetNextPage. On the last page it returns ErrNoNextPage.
func (p *MetaPage[T, M]) GetNextPage(ctx context.Context) (*MetaPage[T, M], error) {
	if !p.HasNextPage() || p.next == nil {
		return nil, ErrNoNextPage
	}
	return p.next(ctx)
}

// pace waits, before a next page is fetched, for a rate limit the last answer spent: the reset when it is within the cap, else an *Error without a send.
func (c *core) pace(ctx context.Context, op string, info ResponseInfo, maxWait time.Duration) error {
	rl := info.RateLimit
	if rl == nil || rl.Remaining > 0 || rl.ResetAt.IsZero() {
		return nil
	}
	wait := rl.ResetAt.Sub(c.clock.Now())
	if wait <= 0 {
		return nil
	}
	limit := time.Duration(house().Retry.MaxRetryWaitS) * time.Second
	if maxWait > 0 {
		limit = maxWait
	}
	if wait <= limit {
		if err := c.clock.Sleep(ctx, wait); err != nil {
			return err
		}
		return nil
	}
	return &Error{
		StatusCode: 429, Code: "rate_limited", RequestID: info.RequestID, Operation: op, Header: info.Header,
		RetryAfter: time.Duration(math.Ceil(wait.Seconds())) * time.Second, kind: "rate_limit",
		msg: "watchtower15: the rate limit is spent for another " + itoa(int(wait.Seconds())) + " seconds, longer than the " + itoa(int(limit.Seconds())) + " the call waits; the next page was not requested",
	}
}

// withCursor copies a Params and sets its cursor field (the one tagged query:"cursor") to the cursor; a nil Params becomes an empty one of the same type.
func withCursor(params any, cursor string) (any, error) {
	v := reflect.ValueOf(params)
	if !v.IsValid() {
		return nil, configError("", "", "a paged operation has Params to carry its cursor")
	}
	isPtr := v.Kind() == reflect.Pointer
	typ := v.Type()
	if isPtr {
		typ = typ.Elem()
	}
	cp := reflect.New(typ)
	if isPtr && !v.IsNil() {
		cp.Elem().Set(v.Elem())
	} else if !isPtr {
		cp.Elem().Set(v)
	}
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Tag.Get("query") == "cursor" {
			field := cp.Elem().Field(i)
			next := reflect.ValueOf(Some(cursor))
			if !next.Type().AssignableTo(field.Type()) {
				return nil, configError("", "", "the cursor parameter is not an optional string")
			}
			field.Set(next)
			if isPtr {
				return cp.Interface(), nil
			}
			return cp.Elem().Interface(), nil
		}
	}
	return nil, configError("", "", "a paged operation takes a cursor parameter")
}
