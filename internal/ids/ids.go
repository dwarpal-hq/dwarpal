// Package ids generates random, URL-safe identifiers.
package ids

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a prefixed id such as "req_k3j…", with 80 bits of randomness.
func New(prefix string) string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("ids: crypto/rand failed: " + err.Error()) // never happens on supported platforms
	}
	return prefix + "_" + strings.ToLower(enc.EncodeToString(b[:]))
}
