package watchtower15

import (
	"regexp"
	"testing"
)

func TestVersionIsXYZ(t *testing.T) {
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(Version) {
		t.Fatalf("Version %q is not X.Y.Z", Version)
	}
}
