package watchtower15

import (
	"context"
	"iter"

	"github.com/watchtower15/watchtower15-go/internal/requestconfig"
	"github.com/watchtower15/watchtower15-go/option"
)

// runner executes an operation of the table for the client that owns it.
type runner struct {
	core *core
}

// newRequestConfig is the configuration a client starts from: nothing given.
func newRequestConfig() *requestconfig.RequestConfig { return &requestconfig.RequestConfig{} }

func call[R any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (R, error) {
	panic("not implemented")
}

func callPage[T any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (*Page[T], error) {
	panic("not implemented")
}

func callMetaPage[T, M any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) (*MetaPage[T, M], error) {
	panic("not implemented")
}

func callEmpty(ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) error {
	panic("not implemented")
}

func all[T any](ctx context.Context, r *runner, op string, path []string, params any, opts []option.RequestOption) iter.Seq2[T, error] {
	panic("not implemented")
}
