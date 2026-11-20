// Package breaker holds the log shipper's stops and holds, per process and token hash, on the client's clock: a stop opened by the log volume limit or a hold after a
// failure keeps lines from being sent until it ends, and a single probe is let through when it has.
package breaker

import (
	"sync"
	"time"
)

// Entry is a stop or hold: until when, and why ("volume_limit" or "held").
type Entry struct {
	UntilMs int64
	Reason  string
}

// Store is one process's breakers, shared by every handler built on a token.
type Store struct {
	mu       sync.Mutex
	entries  map[string]Entry
	reported map[string]int64
}

var process = &Store{entries: map[string]Entry{}, reported: map[string]int64{}}

// Process returns the process-wide store.
func Process() *Store { return process }

// New returns a store of its own, for tests.
func New() *Store { return &Store{entries: map[string]Entry{}, reported: map[string]int64{}} }

// Ms is a time as epoch milliseconds.
func Ms(t time.Time) int64 { return t.UnixMilli() }

// Read returns the entry of a token hash and whether there is one.
func (s *Store) Read(hash string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[hash]
	return e, ok
}

// Open writes a stop or hold until untilMs.
func (s *Store) Open(hash string, untilMs int64, reason string) {
	s.mu.Lock()
	s.entries[hash] = Entry{UntilMs: untilMs, Reason: reason}
	s.mu.Unlock()
}

// Clear removes the entry when it is still the probe written until probeUntilMs: a stop or hold a push opened meanwhile stays.
func (s *Store) Clear(hash string, probeUntilMs int64) {
	s.mu.Lock()
	if e, ok := s.entries[hash]; ok && e.UntilMs == probeUntilMs {
		delete(s.entries, hash)
	}
	s.mu.Unlock()
}

// Reset forgets every stop, hold and report of the store: a test that shares the process-wide store between scenarios starts each with none.
func (s *Store) Reset() {
	s.mu.Lock()
	s.entries = map[string]Entry{}
	s.reported = map[string]int64{}
	s.mu.Unlock()
}

// LastReported is when a standing reason was last reported for a token hash, and whether it ever was.
func (s *Store) LastReported(hash, reason string) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms, ok := s.reported[hash+"|"+reason]
	return ms, ok
}

// MarkReported records that a standing reason was reported at nowMs.
func (s *Store) MarkReported(hash, reason string, nowMs int64) {
	s.mu.Lock()
	s.reported[hash+"|"+reason] = nowMs
	s.mu.Unlock()
}
