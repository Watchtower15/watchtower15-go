package wt15slog

import "github.com/watchtower15/watchtower15-go/v2/internal/breaker"

func newBreaker() *breaker.Store { return breaker.New() }
