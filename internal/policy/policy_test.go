package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

const sample = `
rules:
  - name: staging-auto
    match: {env: staging}
    requester_roles: [engineer]
    roles: [deploy]
    max_duration: 8h
    approvals: 0
  - name: prod-one-approver
    match: {env: prod}
    requester_roles: [engineer]
    roles: [deploy, readonly]
    max_duration: 4h
    approvals: 1
    require_reason: true
`

func TestDecide(t *testing.T) {
	rs, err := LoadYAML(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	eng := domain.Principal{UserID: "u1", Roles: []string{domain.RoleEngineer}}
	auditor := domain.Principal{UserID: "u2", Roles: []string{domain.RoleAuditor}}
	prod := domain.Resource{Labels: map[string]string{"env": "prod"}}
	staging := domain.Resource{Labels: map[string]string{"env": "staging"}}

	cases := []struct {
		name      string
		p         domain.Principal
		res       domain.Resource
		role      string
		d         time.Duration
		allowed   bool
		approvals int
		rule      string
	}{
		{"staging auto-approves", eng, staging, "deploy", 8 * time.Hour, true, 0, "staging-auto"},
		{"prod needs one approver", eng, prod, "deploy", 2 * time.Hour, true, 1, "prod-one-approver"},
		{"prod over max duration", eng, prod, "deploy", 5 * time.Hour, false, 0, "prod-one-approver"},
		{"role not in rule", eng, staging, "readonly", time.Hour, false, 0, ""},
		{"requester role not allowed", auditor, prod, "deploy", time.Hour, false, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rs.Decide(c.p, c.res, c.role, c.d)
			if got.Allowed != c.allowed || got.RequiredApprovals != c.approvals || got.Rule != c.rule {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestLoadYAMLRejectsBadRules(t *testing.T) {
	bad := []string{
		"rules: [{name: x, requester_roles: [engineer], roles: [deploy]}]",          // no max_duration
		"rules: [{requester_roles: [engineer], roles: [deploy], max_duration: 1h}]", // no name
		"rules: [{name: x, requester_roles: [engineer], roles: [deploy], max_duration: 1h, approvals: -1}]",
		"rules: [{name: x, unknown: 1}]",
	}
	for _, b := range bad {
		if _, err := LoadYAML(strings.NewReader(b)); err == nil {
			t.Errorf("expected error for %q", b)
		}
	}
}
