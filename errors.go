package watchtower15

import (
	"errors"
	"fmt"
)

// ErrConfiguration is the kind of every *ConfigError: errors.Is(err, ErrConfiguration) is true for each.
var ErrConfiguration = errors.New("watchtower15: configuration error")

// ConfigError is a refusal before anything is sent: a missing or malformed credential, an out-of-bounds setting, a client option given to a call, an argument
// the SDK refuses. Its message never carries a credential, only its masked form.
type ConfigError struct {
	// Option is the option that was wrong or is needed, such as WithAPIKey; empty when no option is meant.
	Option string

	// Variable is the environment variable that would also have supplied it, such as WT15_API_KEY; empty when none.
	Variable string

	// Reason says what is wrong.
	Reason string
}

// Error returns the message.
func (e *ConfigError) Error() string { return "watchtower15: " + e.Reason }

// Is reports whether target is ErrConfiguration.
func (e *ConfigError) Is(target error) bool { return target == ErrConfiguration }

func configError(option, variable, reason string) *ConfigError {
	return &ConfigError{Option: option, Variable: variable, Reason: reason}
}

// ErrConnection is the kind of every *ConnectionError.
var ErrConnection = errors.New("watchtower15: connection error")

// ConnectionError is a failure to get an answer: the connection, the timeout, an answer over 16 MiB, a cancelled context. Its message carries no header value.
type ConnectionError struct {
	// Op names the operation that was being sent.
	Op string

	// Sent is true when the request was written to the connection, so the server may have acted on it; false when it was never written.
	Sent bool

	// TooLarge is true when the answer went over 16 MiB.
	TooLarge bool

	err error
}

// Error returns the message.
func (e *ConnectionError) Error() string {
	state := "the request was not sent"
	if e.Sent {
		state = "the request was sent"
	}
	return fmt.Sprintf("watchtower15: %s: %v (%s)", e.Op, e.err, state)
}

// Unwrap returns the cause, so errors.Is(err, context.Canceled) and the like work through it.
func (e *ConnectionError) Unwrap() error { return e.err }

// Is reports whether target is ErrConnection.
func (e *ConnectionError) Is(target error) bool { return target == ErrConnection }

// ErrInvalidPayload is the kind of every *InvalidPayloadError.
var ErrInvalidPayload = errors.New("watchtower15: invalid payload")

// InvalidPayloadError is a refusal of a push before anything is sent: an item over its cap, a metric with neither a name nor a uuid, a line that is not text.
type InvalidPayloadError struct {
	// Index is the position of the offending item in the slice given, -1 when it is not about one item.
	Index int

	// Reason says what is wrong.
	Reason string
}

// Error returns the message.
func (e *InvalidPayloadError) Error() string {
	if e.Index >= 0 {
		return fmt.Sprintf("watchtower15: item %d: %s", e.Index, e.Reason)
	}
	return "watchtower15: " + e.Reason
}

// Is reports whether target is ErrInvalidPayload.
func (e *InvalidPayloadError) Is(target error) bool { return target == ErrInvalidPayload }
