package useragent

import (
	"strings"
	"testing"
)

// C7: the User-Agent for the versions and runtimes of the plan's table.
func TestC7UserAgent(t *testing.T) {
	cases := []struct{ version, goVersion, framework, appInfo, want string }{
		{"1.0.0", "go1.26.10", "", "", "watchtower15-go/1.0.0 go/1.26"},
		{"1.0.0", "go1.27.4", "", "", "watchtower15-go/1.0.0 go/1.27"},
		{"1.0.0", "go1.28rc1", "", "", "watchtower15-go/1.0.0 go/1.28"},
		{strings.Repeat("1", 60), "go1.26.10", "", "", "watchtower15-go/" + strings.Repeat("1", 48) + " go/1.26"},
		{"dev-feature/x", "go1.26.10", "", "", "watchtower15-go/dev-feature-x go/1.26"},
		{"v2.0.0+build.5", "go1.26.10", "", "", "watchtower15-go/2.0.0+build.5 go/1.26"},
		{"", "go1.26.10", "", "", "watchtower15-go/dev go/1.26"},
		{"1.0.0", "go1.26.10", "gin/1.11.0", "acme-billing/2.1", "watchtower15-go/1.0.0 go/1.26 gin/1.11.0 acme-billing/2.1"},
		{"1.0.0", "go1.26.10", "", "acme/1", "watchtower15-go/1.0.0 go/1.26 acme/1"},
		{"1.0.0", "devel go1.28-abc", "", "", "watchtower15-go/1.0.0 go/devel-go1.28-abc"},
	}
	for _, tc := range cases {
		if got := Build(tc.version, tc.goVersion, tc.framework, tc.appInfo); got != tc.want {
			t.Errorf("Build(%q, %q, %q, %q) = %q, want %q", tc.version, tc.goVersion, tc.framework, tc.appInfo, got, tc.want)
		}
	}
	long := Build("1.0.0", "devel go1.28-"+strings.Repeat("x", 80), "", "")
	token := strings.Split(strings.SplitN(long, " ", 2)[1], "/")[1]
	if len(token) > 48 {
		t.Errorf("the Go token is %d characters: %q", len(token), long)
	}
	if first := strings.SplitN(Build(strings.Repeat("9", 100), "go1.26.10", "", ""), " ", 2)[0]; len(first) > 64 {
		t.Errorf("the first token is %d characters", len(first))
	}
}
