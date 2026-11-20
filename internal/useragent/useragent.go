// Package useragent builds the SDK's User-Agent header.
package useragent

import (
	"regexp"
	"strings"
)

var (
	unsafe = regexp.MustCompile(`[^0-9A-Za-z.+-]`)
	goRel  = regexp.MustCompile(`^go([0-9]+\.[0-9]+)(\.[0-9]+)?([a-z]+[0-9]*)?$`)
)

// maxVersion is 64 characters less the "watchtower15-go/" prefix (SDK 10 D30).
const maxVersion = 48

// Version sanitises an SDK version: a leading "v" dropped, anything outside [0-9A-Za-z.+-] a dash, cut to 48 characters, "dev" when nothing is left.
func Version(v string) string {
	v = strings.TrimLeft(v, "v")
	v = unsafe.ReplaceAllString(v, "-")
	if len(v) > maxVersion {
		v = v[:maxVersion]
	}
	if v == "" {
		return "dev"
	}
	return v
}

// Runtime is the Go token: major.minor from a release's runtime.Version(), any other form sanitised as a version is.
func Runtime(goVersion string) string {
	if m := goRel.FindStringSubmatch(goVersion); m != nil {
		return m[1]
	}
	s := unsafe.ReplaceAllString(goVersion, "-")
	if len(s) > maxVersion {
		s = s[:maxVersion]
	}
	if s == "" {
		return "unknown"
	}
	return s
}

// Build is `watchtower15-go/<version> go/<maj.min>[ <framework>/<v>][ <appInfo>]`.
func Build(version, goVersion, framework, appInfo string) string {
	h := "watchtower15-go/" + Version(version) + " go/" + Runtime(goVersion)
	if framework != "" {
		h += " " + framework
	}
	if appInfo != "" {
		h += " " + appInfo
	}
	return h
}
