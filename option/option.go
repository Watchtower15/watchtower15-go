// Package option holds every option of the WatchTower15 client and its calls.
package option

import "github.com/watchtower15/watchtower15-go/internal/requestconfig"

// RequestOption is an option of a client or of one call. It is an alias of the internal type, so that this package never imports the root package.
type RequestOption = requestconfig.RequestOption
