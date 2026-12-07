// Package clientlink is the hook the root package sets in its init, through which the log handler reads a client's clock, logger and
// logs-token hash without the root exporting them (D2).
package clientlink

import (
	"log/slog"

	"github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"
)

// Info is what a sub-package may know of a client.
type Info struct {
	// Clock is the client's clock.
	Clock requestconfig.Clock

	// Logger is the client's own-record logger.
	Logger *slog.Logger

	// LogsTokenHash is the SHA-256 of the logs token, hex, "" when the client has none.
	LogsTokenHash string
}

// Lookup is set by the root package: it reads a *watchtower15.Client given as any.
var Lookup func(client any) (Info, bool)
