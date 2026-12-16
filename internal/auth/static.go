// Package auth authenticates API callers. Milestone 1 ships a static
// bearer-token authenticator for single-node trials; OIDC device-code login
// (Google, Entra ID) replaces it in a later milestone behind the same
// httpapi.Authenticator interface.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

type entry struct {
	hash      [32]byte
	principal domain.Principal
}

// StaticTokens maps bearer tokens to principals.
type StaticTokens struct {
	entries []entry
}

// StaticUser is one configured user.
type StaticUser struct {
	Token  string   `yaml:"token"`
	UserID string   `yaml:"id"`
	Email  string   `yaml:"email"`
	Roles  []string `yaml:"roles"`
}

// minTokenLen keeps guessable tokens out of config.
const minTokenLen = 24

// NewStaticTokens validates users and returns an authenticator.
func NewStaticTokens(users []StaticUser) (*StaticTokens, error) {
	seen := map[string]bool{}
	st := &StaticTokens{}
	for _, u := range users {
		if u.UserID == "" || len(u.Roles) == 0 {
			return nil, fmt.Errorf("user %q: id and roles are required", u.Email)
		}
		if len(u.Token) < minTokenLen {
			return nil, fmt.Errorf("user %q: token must be at least %d characters", u.UserID, minTokenLen)
		}
		if seen[u.Token] || seen["id:"+u.UserID] {
			return nil, fmt.Errorf("user %q: duplicate id or token", u.UserID)
		}
		seen[u.Token], seen["id:"+u.UserID] = true, true
		st.entries = append(st.entries, entry{
			hash:      sha256.Sum256([]byte(u.Token)),
			principal: domain.Principal{UserID: u.UserID, Email: u.Email, Roles: u.Roles},
		})
	}
	return st, nil
}

// LoadYAML reads `users: [...]`.
func LoadYAML(r io.Reader) (*StaticTokens, error) {
	var doc struct {
		Users []StaticUser `yaml:"users"`
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse users: %w", err)
	}
	return NewStaticTokens(doc.Users)
}

// Authenticate resolves the request's bearer token. Every entry is compared
// in constant time so timing does not reveal which tokens exist.
func (s *StaticTokens) Authenticate(r *http.Request) (domain.Principal, error) {
	h := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || token == "" {
		return domain.Principal{}, domain.ErrUnauthenticated
	}
	sum := sha256.Sum256([]byte(token))
	var found *domain.Principal
	for i := range s.entries {
		if subtle.ConstantTimeCompare(sum[:], s.entries[i].hash[:]) == 1 {
			found = &s.entries[i].principal
		}
	}
	if found == nil {
		return domain.Principal{}, domain.ErrUnauthenticated
	}
	return *found, nil
}
