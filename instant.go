package watchtower15

import "time"

// Instant is a point in time that reads and writes epoch milliseconds, held in UTC.
type Instant struct {
	time.Time
}

// MarshalJSON writes the epoch milliseconds.
func (i Instant) MarshalJSON() ([]byte, error) {
	panic("not implemented")
}

// UnmarshalJSON reads epoch milliseconds.
func (i *Instant) UnmarshalJSON(b []byte) error {
	panic("not implemented")
}
