package watchtower15

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// Instant is a point in time that reads and writes epoch milliseconds, held in UTC. A null reads as the zero value; a field that can be null is a *Instant, which is
// nil for it.
type Instant struct {
	time.Time
}

// MarshalJSON writes the epoch milliseconds as an integer.
func (i Instant) MarshalJSON() ([]byte, error) {
	return []byte(strconv.FormatInt(i.UnixMilli(), 10)), nil
}

// UnmarshalJSON reads epoch milliseconds.
func (i *Instant) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("an instant is epoch milliseconds: %w", err)
	}
	ms, err := n.Int64()
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil {
			return fmt.Errorf("an instant is epoch milliseconds: %w", err)
		}
		ms = int64(f)
	}
	i.Time = time.UnixMilli(ms).UTC()
	return nil
}
