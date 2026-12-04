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

// Page is one page of a list: its items, its paging fields, the total when the call asked for it, and the raw side of the answer. A page list (servers, domains,
// most lists) answers CurrentPage, PerPage and LastPage and is followed by page; a time list (log search, a service's scans and runs) answers NextCursor and is
// followed by cursor; the other form's fields stay empty (WT15-API-00031 D8). GetNextPage fetches the next page; the …All method of the operation walks every
// item lazily instead.
type Page[T any] struct {
	// Data is the page's items.
	Data []T

	// NextCursor is the cursor of the next page on a time list, empty on its last page and on a page list.
	NextCursor string

	// CurrentPage is the page this answer holds, from 1, on a page list; nil on a time list.
	CurrentPage *int64

	// PerPage is how many items a page holds, on a page list; nil on a time list.
	PerPage *int64

	// LastPage is the last page, at least 1, on a page list; nil on a time list.
	LastPage *int64

	// Total is the total count when the call asked for it (include_total), nil otherwise.
	Total *int64

	// Info is the raw side of the answer.
	Info ResponseInfo

	next func(ctx context.Context) (*Page[T], error)
}

// HasNextPage reports whether another page follows: a cursor on a time list, a CurrentPage below LastPage on a page list.
func (p *Page[T]) HasNextPage() bool {
	return p != nil && hasNext(p.NextCursor, p.CurrentPage, p.LastPage)
}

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

	// NextCursor is the cursor of the next page on a time list, empty on its last page and on a page list.
	NextCursor string

	// CurrentPage is the page this answer holds, from 1, on a page list; nil on a time list.
	CurrentPage *int64

	// PerPage is how many items a page holds, on a page list; nil on a time list.
	PerPage *int64

	// LastPage is the last page, at least 1, on a page list; nil on a time list.
	LastPage *int64

	// Total is the total count when the call asked for it, nil otherwise.
	Total *int64

	// Meta is the envelope's meta, nil when it carried none.
	Meta *M

	// Info is the raw side of the answer.
	Info ResponseInfo

	next func(ctx context.Context) (*MetaPage[T, M], error)
}

// HasNextPage reports whether another page follows, as Page.HasNextPage does.
func (p *MetaPage[T, M]) HasNextPage() bool {
	return p != nil && hasNext(p.NextCursor, p.CurrentPage, p.LastPage)
}

// hasNext is whether a page has a next: its cursor on a time list, else a current page below the last on a page list.
func hasNext(cursor string, current, last *int64) bool {
	if cursor != "" {
		return true
	}
	return current != nil && last != nil && *current < *last
}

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

// withNext copies a Params and sets what asks for the next page: the cursor field (tagged query:"cursor") on a time list, else the page field (tagged
// query:"page") to the next page's number on a page list; a nil Params becomes an empty one of the same type.
func withNext(params any, cursor string, page int64) (any, error) {
	v := reflect.ValueOf(params)
	if !v.IsValid() {
		return nil, configError("", "", "a paged operation has Params to carry its cursor or page")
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
	name, next, kind := "cursor", reflect.ValueOf(Some(cursor)), "an optional string"
	if cursor == "" {
		name, next, kind = "page", reflect.ValueOf(Some(page)), "an optional integer"
	}
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Tag.Get("query") == name {
			field := cp.Elem().Field(i)
			if !next.Type().AssignableTo(field.Type()) {
				return nil, configError("", "", "the "+name+" parameter is not "+kind)
			}
			field.Set(next)
			if isPtr {
				return cp.Interface(), nil
			}
			return cp.Elem().Interface(), nil
		}
	}
	if cursor != "" {
		return nil, configError("", "", "a time list takes a cursor parameter")
	}
	return nil, configError("", "", "a page list takes a page parameter")
}
