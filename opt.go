package watchtower15

import (
	"bytes"
	"encoding/json"
)

const (
	optAbsent uint8 = iota
	optNull
	optValue
)

// Opt is an optional request field with three states: absent (the zero value), null (Null) and a value (Some). A field tagged omitzero leaves an absent Opt out of the
// body, and an absent or null one out of the query; a PUT is a full replacement where an explicit null clears and an absent field keeps what is stored.
type Opt[T any] struct {
	value T
	state uint8
}

// Some returns an Opt holding v.
func Some[T any](v T) Opt[T] { return Opt[T]{value: v, state: optValue} }

// Null returns an Opt that sends null.
func Null[T any]() Opt[T] { return Opt[T]{state: optNull} }

// Int returns an Opt[int64] holding v, since Some(100) would infer Opt[int].
func Int(v int64) Opt[int64] { return Some(v) }

// Float returns an Opt[float64] holding v.
func Float(v float64) Opt[float64] { return Some(v) }

// String returns an Opt[string] holding v.
func String(v string) Opt[string] { return Some(v) }

// Bool returns an Opt[bool] holding v.
func Bool(v bool) Opt[bool] { return Some(v) }

// IsZero reports whether the field is absent, which omitzero uses to leave it out.
func (o Opt[T]) IsZero() bool { return o.state == optAbsent }

// IsNull reports whether the field is null.
func (o Opt[T]) IsNull() bool { return o.state == optNull }

// Value returns the value and whether there is one.
func (o Opt[T]) Value() (T, bool) { return o.value, o.state == optValue }

// optional is how the query walk reads an Opt of any type without importing it.
type optional interface {
	optState() uint8
	optAny() any
}

func (o Opt[T]) optState() uint8 { return o.state }

func (o Opt[T]) optAny() any { return o.value }

// MarshalJSON writes null, or the value; an absent field is normally left out by omitzero, and writes null where it is not.
func (o Opt[T]) MarshalJSON() ([]byte, error) {
	if o.state != optValue {
		return []byte("null"), nil
	}
	return json.Marshal(o.value)
}

// UnmarshalJSON reads null or a value.
func (o *Opt[T]) UnmarshalJSON(b []byte) error {
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		*o = Opt[T]{state: optNull}
		return nil
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*o = Opt[T]{value: v, state: optValue}
	return nil
}
