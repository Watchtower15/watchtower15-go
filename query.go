package watchtower15

import (
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/watchtower15/watchtower15-go/v2/internal/query"
)

// queryField is one field of a Params type carrying a `query` tag.
type queryField struct {
	index int
	name  string
}

var queryFields sync.Map // reflect.Type -> []queryField

func queryFieldsOf(t reflect.Type) []queryField {
	if cached, ok := queryFields.Load(t); ok {
		if fields, ok := cached.([]queryField); ok {
			return fields
		}
	}
	var fields []queryField
	for i := 0; i < t.NumField(); i++ {
		if name, ok := t.Field(i).Tag.Lookup("query"); ok && name != "" {
			fields = append(fields, queryField{index: i, name: name})
		}
	}
	queryFields.Store(t, fields)
	return fields
}

var optionalType = reflect.TypeFor[optional]()

// queryPairs reads the `query` tags of a Params (a struct, or a pointer to one, nil allowed) into the pairs internal/query encodes: an absent or null Opt is dropped, a bool
// is 1 or 0, an Instant its epoch milliseconds, a number in Go's shortest form, an enum its string, a list one value per item.
func queryPairs(params any) ([]query.Pair, error) {
	v := reflect.ValueOf(params)
	for v.IsValid() && v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, nil
		}
		v = v.Elem()
	}
	if !v.IsValid() || v.Kind() != reflect.Struct {
		return nil, nil
	}
	var pairs []query.Pair
	for _, f := range queryFieldsOf(v.Type()) {
		fv := v.Field(f.index)
		if fv.CanInterface() && fv.Type().Implements(optionalType) {
			o, ok := fv.Interface().(optional)
			if !ok || o.optState() != optValue {
				continue
			}
			fv = reflect.ValueOf(o.optAny())
		}
		values, list, err := queryValues(fv)
		if err != nil {
			return nil, configError("", "", fmt.Sprintf("the query parameter %s: %v", f.name, err))
		}
		if values == nil {
			continue
		}
		pairs = append(pairs, query.Pair{Name: f.name, Values: values, List: list})
	}
	return pairs, nil
}

var (
	instantType = reflect.TypeFor[Instant]()
	timeType    = reflect.TypeFor[time.Time]()
)

func queryValues(v reflect.Value) (values []string, list bool, err error) {
	for v.IsValid() && v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, false, nil
		}
		v = v.Elem()
	}
	if !v.IsValid() {
		return nil, false, nil
	}
	if v.Type() == instantType {
		if iv, ok := v.Interface().(Instant); ok {
			return []string{strconv.FormatInt(iv.UnixMilli(), 10)}, false, nil
		}
	}
	if v.Type() == timeType {
		if tv, ok := v.Interface().(time.Time); ok {
			return []string{strconv.FormatInt(tv.UnixMilli(), 10)}, false, nil
		}
	}
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		out := make([]string, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			item, _, ierr := queryValues(v.Index(i))
			if ierr != nil {
				return nil, false, ierr
			}
			out = append(out, item...)
		}
		return out, true, nil
	case reflect.String:
		return []string{v.String()}, false, nil
	case reflect.Bool:
		if v.Bool() {
			return []string{"1"}, false, nil
		}
		return []string{"0"}, false, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return []string{strconv.FormatInt(v.Int(), 10)}, false, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return []string{strconv.FormatUint(v.Uint(), 10)}, false, nil
	case reflect.Float32, reflect.Float64:
		return []string{strconv.FormatFloat(v.Float(), 'f', -1, 64)}, false, nil
	}
	return nil, false, fmt.Errorf("a %s has no query form", v.Type())
}
