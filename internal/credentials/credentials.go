// Package credentials holds the shapes of the three credentials, checked locally so a wrong or truncated one never reaches a host.
package credentials

import (
	"hash/crc32"
	"regexp"
	"strings"
)

// The prefixes of the three credentials; the backend mints them, and a change to a minted shape ships an SDK release first.
const (
	APIKeyPrefix       = "wt15ak_"
	MetricsTokenPrefix = "wt15ms_"
	LogsTokenPrefix    = "wt15ls_"
)

// Kinds, as KindOf names them.
const (
	KindAPIKey       = "api_key"
	KindMetricsToken = "metrics_token"
	KindLogsToken    = "logs_token"
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Whitespace is the set PHP trims: space, tab, LF, CR, NUL and VT.
const Whitespace = " \t\n\r\x00\x0b"

// Trim removes the surrounding whitespace of a credential.
func Trim(s string) string { return strings.Trim(s, Whitespace) }

// IsAPIKey reports whether v has the shape of an API key: the prefix, 64 lower-case hex characters and a 6-character checksum.
func IsAPIKey(v string) bool {
	if len(v) != 77 || !strings.HasPrefix(v, APIKeyPrefix) {
		return false
	}
	body := v[7:71]
	if !hex64.MatchString(body) {
		return false
	}
	return Checksum(body) == v[71:]
}

// IsMetricsToken reports whether v has the shape of a metric source token.
func IsMetricsToken(v string) bool { return isToken(v, MetricsTokenPrefix) }

// IsLogsToken reports whether v has the shape of a log source token.
func IsLogsToken(v string) bool { return isToken(v, LogsTokenPrefix) }

func isToken(v, prefix string) bool {
	return len(v) == 71 && strings.HasPrefix(v, prefix) && hex64.MatchString(v[7:])
}

// Checksum is the base62 of the IEEE CRC-32 of an API key's body, left-padded with zeros to six characters.
func Checksum(body string) string {
	n := crc32.ChecksumIEEE([]byte(body))
	var enc []byte
	for n > 0 {
		enc = append([]byte{base62[n%62]}, enc...)
		n /= 62
	}
	for len(enc) < 6 {
		enc = append([]byte{'0'}, enc...)
	}
	return string(enc)
}

// KindOf is what a value is, by its prefix: KindAPIKey, KindMetricsToken, KindLogsToken, or "".
func KindOf(v string) string {
	switch {
	case strings.HasPrefix(v, APIKeyPrefix):
		return KindAPIKey
	case strings.HasPrefix(v, MetricsTokenPrefix):
		return KindMetricsToken
	case strings.HasPrefix(v, LogsTokenPrefix):
		return KindLogsToken
	}
	return ""
}

// Mask is a masked form: the prefix, an ellipsis and four characters (an API key's are the four before its checksum). A value with no known prefix shows nothing of itself.
func Mask(v string) string {
	switch KindOf(v) {
	case "":
		return "…"
	case KindAPIKey:
		tail := ""
		if len(v) >= 17 {
			tail = v[len(v)-10 : len(v)-6]
		}
		return APIKeyPrefix + "…" + tail
	}
	tail := ""
	if len(v) >= 11 {
		tail = v[len(v)-4:]
	}
	return v[:7] + "…" + tail
}

// Describe is a sentence naming what a value is, for a value given in the wrong slot.
func Describe(v string) string {
	switch KindOf(v) {
	case KindAPIKey:
		return "an API key (`" + Mask(v) + "`)"
	case KindMetricsToken:
		return "a metric source token (`" + Mask(v) + "`)"
	case KindLogsToken:
		return "a log source token (`" + Mask(v) + "`)"
	}
	return "an unrecognised value (`…`)"
}

// Slot names where a kind of credential belongs: the option and the variable.
type Slot struct {
	Option   string
	Variable string
	Kind     string
	Shape    string
}

// Slots are the three places a credential can go.
var Slots = map[string]Slot{
	KindAPIKey:       {Option: "WithAPIKey", Variable: "WT15_API_KEY", Kind: KindAPIKey, Shape: "an API key: `wt15ak_`, 64 lower-case hex characters and a 6-character checksum"},
	KindMetricsToken: {Option: "WithMetricsToken", Variable: "WT15_METRICS_TOKEN", Kind: KindMetricsToken, Shape: "a metric source token: `wt15ms_` and 64 lower-case hex characters"},
	KindLogsToken:    {Option: "WithLogsToken", Variable: "WT15_LOGS_TOKEN", Kind: KindLogsToken, Shape: "a log source token: `wt15ls_` and 64 lower-case hex characters"},
}

// Problem is why a credential was refused.
type Problem struct {
	Option   string
	Variable string
	Reason   string
}

// Check trims a credential and checks it against the slot it was given in. An empty one is absent: ("", nil).
func Check(value, kind string) (string, *Problem) {
	value = Trim(value)
	if value == "" {
		return "", nil
	}
	slot := Slots[kind]
	var ok bool
	switch kind {
	case KindAPIKey:
		ok = IsAPIKey(value)
	case KindMetricsToken:
		ok = IsMetricsToken(value)
	default:
		ok = IsLogsToken(value)
	}
	if ok {
		return value, nil
	}
	if actual := KindOf(value); actual != "" && actual != kind {
		right := Slots[actual]
		return "", &Problem{Option: slot.Option, Variable: slot.Variable,
			Reason: "this is " + Describe(value) + ": pass it as option." + right.Option + " (" + right.Variable + "), not option." + slot.Option}
	}
	return "", &Problem{Option: slot.Option, Variable: slot.Variable,
		Reason: "`" + kind + "` (`" + Mask(value) + "`) given to option." + slot.Option + " is not the shape of " + slot.Shape + "; check it was pasted whole"}
}
