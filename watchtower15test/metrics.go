package watchtower15test

import (
	"sync"
	"testing"
)

// Metrics records Increment and Gauge, for code typed against the application's own interface that an *watchtower15.Aggregator satisfies in production.
type Metrics struct {
	mu         sync.Mutex
	increments map[string]int64
	gauges     map[string]float64
}

// NewMetrics returns an empty recorder.
func NewMetrics() *Metrics {
	return &Metrics{increments: map[string]int64{}, gauges: map[string]float64{}}
}

// Increment adds by to the count of key.
func (m *Metrics) Increment(key string, by int64) {
	m.mu.Lock()
	m.increments[key] += by
	m.mu.Unlock()
}

// Gauge sets the level of key.
func (m *Metrics) Gauge(key string, v float64) {
	m.mu.Lock()
	m.gauges[key] = v
	m.mu.Unlock()
}

// Increments returns the sum added to each key.
func (m *Metrics) Increments() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.increments))
	for k, v := range m.increments {
		out[k] = v
	}
	return out
}

// Gauges returns the last level of each key.
func (m *Metrics) Gauges() map[string]float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]float64, len(m.gauges))
	for k, v := range m.gauges {
		out[k] = v
	}
	return out
}

// AssertIncremented fails the test unless the keys' counts sum to by.
func (m *Metrics) AssertIncremented(t testing.TB, key string, by int64) {
	t.Helper()
	if got := m.Increments()[key]; got != by {
		t.Errorf("watchtower15test: %s was incremented by %d, want %d", key, got, by)
	}
}
