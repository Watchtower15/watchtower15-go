package watchtower15

import (
	"context"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

// Me returns the API key's own record: GET /v1/me, the one operation the emitter maps by hand. It needs the API key.
func (c *Client) Me(ctx context.Context, opts ...option.RequestOption) (*MeView, error) {
	return call[*MeView](ctx, c.runner, "public.me.view", nil, nil, opts)
}
