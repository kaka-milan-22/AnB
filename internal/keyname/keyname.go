// Package keyname defines the flat vault key used by Alice and Bob.
package keyname

import (
	"regexp"
	"strings"
)

const Default = "default"

// Vault components preserve case and underscores. Hyphens remain internal.
// Stored spelling is also used verbatim for AAD and approval challenges.
const Component = `[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?`
const Pattern = Component + `(?:\.` + Component + `)?`

var valid = regexp.MustCompile("^" + Pattern + "$")
var component = regexp.MustCompile("^" + Component + "$")

func Valid(s string) bool          { return valid.MatchString(s) }
func ValidNamespace(s string) bool { return component.MatchString(s) }

// ValidStored is the shared Wire 401 and backup contract. Only lookups may
// use the historical default. alias, never new entries or stored AAD.
func ValidStored(s string) bool {
	return len(s) <= 128 && Valid(s) && Canonical(s) == s
}

// Canonical maps an explicit default qualifier to the historical storage/AAD key.
func Canonical(s string) string {
	ns, name, qualified := strings.Cut(s, ".")
	if qualified && ns == Default && !strings.Contains(name, ".") {
		return name
	}
	return s
}

func Split(s string) (namespace, name string) {
	if ns, key, ok := strings.Cut(s, "."); ok {
		return ns, key
	}
	return Default, s
}
