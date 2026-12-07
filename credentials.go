package watchtower15

import "github.com/watchtower15/watchtower15-go/v2/internal/credentials"

// IsAPIKey reports whether s has the shape of an API key (its prefix, 64 hex characters and its checksum), as NewClient checks it.
func IsAPIKey(s string) bool { return credentials.IsAPIKey(s) }

// IsMetricsToken reports whether s has the shape of a metric source token.
func IsMetricsToken(s string) bool { return credentials.IsMetricsToken(s) }

// IsLogsToken reports whether s has the shape of a log source token.
func IsLogsToken(s string) bool { return credentials.IsLogsToken(s) }
