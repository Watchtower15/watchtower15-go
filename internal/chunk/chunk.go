// Package chunk cuts a push into requests under the caps, and gzips each. It deals in encoded items and plain errors: the root package builds the SDK's errors.
package chunk

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
)

// Chunk is one request body: the JSON envelope holding Count items, and whether one of them is old enough to need a content key.
type Chunk struct {
	JSON     []byte
	Count    int
	Backfill bool
}

// ItemError is an item that cannot be sent at all: it alone is over the cap of one request.
type ItemError struct {
	Index int
	Size  int
	Max   int
}

// Error returns the message.
func (e *ItemError) Error() string {
	return fmt.Sprintf("item %d is %d bytes encoded, over the %d-byte cap of one request", e.Index, e.Size, e.Max)
}

// Cut packs the encoded items, in order, into envelopes {"<envelopeKey>":[…]} of at most maxItems items and maxBytes bytes. backfill[i] says whether item i is
// old enough to need a content key; it may be shorter than items. An item over the cap alone is an *ItemError, before anything is sent.
func Cut(envelopeKey string, items [][]byte, backfill []bool, maxItems, maxBytes int) ([]Chunk, error) {
	open := `{"` + envelopeKey + `":[`
	overhead := len(open) + 2
	for i, it := range items {
		if len(it)+overhead > maxBytes {
			return nil, &ItemError{Index: i, Size: len(it), Max: maxBytes}
		}
	}
	var chunks []Chunk
	var current [][]byte
	size := overhead
	old := false
	flush := func() {
		var b strings.Builder
		b.WriteString(open)
		for i, it := range current {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(it)
		}
		b.WriteString("]}")
		chunks = append(chunks, Chunk{JSON: []byte(b.String()), Count: len(current), Backfill: old})
	}
	for i, it := range items {
		add := len(it)
		if len(current) > 0 {
			add++
		}
		if len(current) > 0 && (len(current) >= maxItems || size+add > maxBytes) {
			flush()
			current, size, old = nil, overhead, false
			add = len(it)
		}
		current = append(current, it)
		size += add
		if i < len(backfill) && backfill[i] {
			old = true
		}
	}
	flush()
	return chunks, nil
}

// Gzip compresses a body at level 6 with a zero header time, so a rebuilt body is byte for byte the same.
func Gzip(body []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, 6)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
