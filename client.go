package watchtower15

import "github.com/watchtower15/watchtower15-go/option"

// Client is the WatchTower15 client. It is safe for concurrent use: build one and share it.
type Client struct {
	APIServices

	r *runner //nolint:unused // read by NewClient once row 3.3 fills it
}

// NewClient builds a client from options; it reads no environment unless option.WithEnvironment is given.
func NewClient(opts ...option.RequestOption) (*Client, error) {
	panic("not implemented")
}
