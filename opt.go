package watchtower15

// Opt is an optional request field with three states: absent (the zero value), null and a value.
type Opt[T any] struct {
	value T     //nolint:unused // read by the helpers once row 4.1 fills them
	state uint8 //nolint:unused // read by the helpers once row 4.1 fills them
}

// Some returns an Opt holding v.
func Some[T any](v T) Opt[T] {
	panic("not implemented")
}

// Null returns an Opt that sends null.
func Null[T any]() Opt[T] {
	panic("not implemented")
}

// Int returns an Opt[int64] holding v.
func Int(v int64) Opt[int64] {
	panic("not implemented")
}

// Float returns an Opt[float64] holding v.
func Float(v float64) Opt[float64] {
	panic("not implemented")
}

// String returns an Opt[string] holding v.
func String(v string) Opt[string] {
	panic("not implemented")
}

// Bool returns an Opt[bool] holding v.
func Bool(v bool) Opt[bool] {
	panic("not implemented")
}

// IsZero reports whether the field is absent, which omitzero uses to leave it out.
func (o Opt[T]) IsZero() bool {
	panic("not implemented")
}

// MarshalJSON writes null or the value.
func (o Opt[T]) MarshalJSON() ([]byte, error) {
	panic("not implemented")
}

// UnmarshalJSON reads null or a value.
func (o *Opt[T]) UnmarshalJSON(b []byte) error {
	panic("not implemented")
}
