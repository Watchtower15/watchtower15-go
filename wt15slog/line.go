package wt15slog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
)

// levelOf maps a slog level to an ingest level: below Info debug; Info to Info+1 info; Info+2 to Warn-1 notice; Warn to Error-1 warning; Error to Error+3 error;
// Error+4 to Error+7 critical; Error+8 to Error+11 alert; Error+12 and above emergency. The four standard levels land on their namesakes.
func levelOf(l slog.Level) watchtower15.LogLevel {
	switch {
	case l < slog.LevelInfo:
		return watchtower15.LogLevelDebug
	case l < slog.LevelInfo+2:
		return watchtower15.LogLevelInfo
	case l < slog.LevelWarn:
		return watchtower15.LogLevelNotice
	case l < slog.LevelError:
		return watchtower15.LogLevelWarning
	case l < slog.LevelError+4:
		return watchtower15.LogLevelError
	case l < slog.LevelError+8:
		return watchtower15.LogLevelCritical
	case l < slog.LevelError+12:
		return watchtower15.LogLevelAlert
	}
	return watchtower15.LogLevelEmergency
}

// obj is an ordered JSON object: a value is raw JSON bytes or a nested *obj.
type obj struct {
	keys []string
	vals map[string]any
}

func newObj() *obj { return &obj{vals: map[string]any{}} }

func (o *obj) set(key string, v any) {
	if _, ok := o.vals[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = v
}

func (o *obj) child(key string) *obj {
	if c, ok := o.vals[key].(*obj); ok {
		return c
	}
	c := newObj()
	o.set(key, c)
	return c
}

func (o *obj) clone() *obj {
	c := newObj()
	for _, k := range o.keys {
		switch v := o.vals[k].(type) {
		case *obj:
			c.set(k, v.clone())
		default:
			c.set(k, v)
		}
	}
	return c
}

// empty reports whether the object, groups included, holds no value: a group with nothing in it is left out.
func (o *obj) empty() bool {
	for _, k := range o.keys {
		if c, ok := o.vals[k].(*obj); ok {
			if !c.empty() {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func (o *obj) write(b *bytes.Buffer) {
	b.WriteByte('{')
	first := true
	for _, k := range o.keys {
		if c, ok := o.vals[k].(*obj); ok && c.empty() {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		kb, _ := marshalLiteral(k)
		b.Write(kb)
		b.WriteByte(':')
		switch v := o.vals[k].(type) {
		case *obj:
			v.write(b)
		case json.RawMessage:
			b.Write(v)
		}
	}
	b.WriteByte('}')
}

func marshalLiteral(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// valueJSON is the JSON of a resolved slog value: numbers and booleans as such, a time as RFC 3339, a duration in nanoseconds, an error as its message, anything else
// through encoding/json and, failing that, its text.
func valueJSON(v slog.Value) json.RawMessage {
	var out any
	switch v.Kind() {
	case slog.KindString:
		out = v.String()
	case slog.KindInt64:
		out = v.Int64()
	case slog.KindUint64:
		out = v.Uint64()
	case slog.KindFloat64:
		out = v.Float64()
	case slog.KindBool:
		out = v.Bool()
	case slog.KindDuration:
		out = int64(v.Duration())
	case slog.KindTime:
		out = v.Time().Format(time.RFC3339Nano)
	default:
		held := v.Any()
		if err, ok := held.(error); ok {
			out = err.Error()
		} else {
			out = held
		}
	}
	b, err := marshalLiteral(out)
	if err != nil {
		b, _ = marshalLiteral(fmt.Sprintf("%+v", out))
	}
	return json.RawMessage(b)
}

// add puts an attribute into the object at the groups' path, running ReplaceAttr on it as slog.HandlerOptions does: on every attribute that is not a group, with the
// names of the open groups.
func (h *Handler) add(o *obj, groups []string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() != slog.KindGroup && h.replace != nil {
		a = h.replace(groups, a)
		a.Value = a.Value.Resolve()
	}
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		members := a.Value.Group()
		if len(members) == 0 {
			return
		}
		target, path := o, groups
		if a.Key != "" {
			target = o.child(a.Key)
			path = append(append([]string(nil), groups...), a.Key)
		}
		for _, m := range members {
			h.add(target, path, m)
		}
		return
	}
	if a.Key == "" {
		return
	}
	o.set(a.Key, valueJSON(a.Value))
}
