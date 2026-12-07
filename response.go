package watchtower15

import "github.com/watchtower15/watchtower15-go/v2/internal/requestconfig"

// ResponseInfo is the raw side of an answer: its status, headers, request id, operation, rate limit and decoded body.
type ResponseInfo = requestconfig.ResponseInfo

// RateLimit is what the X-RateLimit-* headers of an answer say.
type RateLimit = requestconfig.RateLimit
