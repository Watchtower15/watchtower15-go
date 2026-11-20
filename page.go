package watchtower15

import "context"

// Page is one page of a list.
type Page[T any] struct {
	// Data is the page's items.
	Data []T

	// NextCursor is the cursor of the next page, empty when there is none.
	NextCursor string

	// Total is the total count when the call asked for it.
	Total *int64

	// Info is the raw side of the answer.
	Info ResponseInfo
}

// HasNextPage reports whether another page follows.
func (p *Page[T]) HasNextPage() bool {
	panic("not implemented")
}

// GetNextPage fetches the next page.
func (p *Page[T]) GetNextPage(ctx context.Context) (*Page[T], error) {
	panic("not implemented")
}

// MetaPage is a page whose envelope also carries meta.
type MetaPage[T, M any] struct {
	// Data is the page's items.
	Data []T

	// NextCursor is the cursor of the next page, empty when there is none.
	NextCursor string

	// Total is the total count when the call asked for it.
	Total *int64

	// Meta is the envelope's meta.
	Meta *M

	// Info is the raw side of the answer.
	Info ResponseInfo
}

// HasNextPage reports whether another page follows.
func (p *MetaPage[T, M]) HasNextPage() bool {
	panic("not implemented")
}

// GetNextPage fetches the next page.
func (p *MetaPage[T, M]) GetNextPage(ctx context.Context) (*MetaPage[T, M], error) {
	panic("not implemented")
}
