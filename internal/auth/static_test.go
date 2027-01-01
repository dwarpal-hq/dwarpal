package auth

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

func TestAuthenticate(t *testing.T) {
	st, err := LoadYAML(strings.NewReader(`
users:
  - {id: alice, email: alice@example.com, token: alice-token-0123456789abcdef, roles: [engineer]}
`))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"Bearer alice-token-0123456789abcdef": true,
		"Bearer wrong-token-0123456789abcdef": false,
		"alice-token-0123456789abcdef":        false,
		"":                                    false,
	}
	for header, ok := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", header)
		p, err := st.Authenticate(r)
		if ok && (err != nil || p.UserID != "alice") {
			t.Errorf("%q: want alice, got %v %v", header, p, err)
		}
		if !ok && !errors.Is(err, domain.ErrUnauthenticated) {
			t.Errorf("%q: want unauthenticated, got %v", header, err)
		}
	}
}

func TestRejectsWeakOrDuplicateTokens(t *testing.T) {
	bad := [][]StaticUser{
		{{UserID: "a", Token: "short", Roles: []string{"engineer"}}},
		{{UserID: "a", Token: "alice-token-0123456789abcdef"}},
		{
			{UserID: "a", Token: "alice-token-0123456789abcdef", Roles: []string{"engineer"}},
			{UserID: "b", Token: "alice-token-0123456789abcdef", Roles: []string{"engineer"}},
		},
	}
	for i, users := range bad {
		if _, err := NewStaticTokens(users); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}
