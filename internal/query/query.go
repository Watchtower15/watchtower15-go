// Package query encodes a query string by the SDK's rule (PHP's, PAGE-02): keys sorted, a list as name[]=v for each value with the brackets literal, every byte
// outside A-Za-z0-9-_.~ percent-encoded in upper case (RFC 3986; a space is %20, never +). It takes pairs of names and plain text values and has no reflection.
package query

import (
	"sort"
	"strings"
)

// Pair is one query parameter: its wire name and its values already as text. A List writes name[]=v for each value; otherwise Values holds one.
type Pair struct {
	Name   string
	Values []string
	List   bool
}

const upperHex = "0123456789ABCDEF"

// Escape percent-encodes s as PHP's rawurlencode does.
func Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

// Encode writes the pairs sorted by name, joined with &; it writes "" for none.
func Encode(pairs []Pair) string {
	sorted := append([]Pair(nil), pairs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var parts []string
	for _, p := range sorted {
		name := Escape(p.Name)
		if p.List {
			for _, v := range p.Values {
				parts = append(parts, name+"[]="+Escape(v))
			}
			continue
		}
		for _, v := range p.Values {
			parts = append(parts, name+"="+Escape(v))
		}
	}
	return strings.Join(parts, "&")
}
