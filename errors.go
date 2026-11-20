package watchtower15

import "errors"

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
