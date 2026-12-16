package grants_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/audit"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
	"github.com/dwarpal-hq/dwarpal/internal/grants"
	"github.com/dwarpal-hq/dwarpal/internal/inventory"
	"github.com/dwarpal-hq/dwarpal/internal/policy"
	"github.com/dwarpal-hq/dwarpal/internal/store/memory"
)

var (
	alice = domain.Principal{UserID: "alice", Roles: []string{domain.RoleEngineer}}
	bob   = domain.Principal{UserID: "bob", Roles: []string{domain.RoleEngineer, domain.RoleApprover}}
	carol = domain.Principal{UserID: "carol", Roles: []string{domain.RoleApprover}}
	eve   = domain.Principal{UserID: "eve", Roles: []string{domain.RoleEngineer}}
)

type fixture struct {
	svc   *grants.Service
	log   *memory.AuditLog
	clock *time.Time
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	inv, err := inventory.NewStatic([]domain.Resource{
		{ID: "prod-api-1", Kind: domain.KindSSH, Address: "10.0.0.1:22", Labels: map[string]string{"env": "prod"}, Logins: map[string]string{"deploy": "ubuntu"}},
		{ID: "stg-api-1", Kind: domain.KindSSH, Address: "10.0.1.1:22", Labels: map[string]string{"env": "staging"}, Logins: map[string]string{"deploy": "ubuntu"}},
		{ID: "prod-db-1", Kind: domain.KindSSH, Address: "10.0.0.2:22", Labels: map[string]string{"env": "prod", "tier": "db"}, Logins: map[string]string{"deploy": "ubuntu"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.NewRules([]policy.Rule{
		{Name: "prod-db-two", Match: map[string]string{"env": "prod", "tier": "db"}, RequesterRoles: []string{"engineer"}, Roles: []string{"deploy"}, MaxDuration: 2 * time.Hour, Approvals: 2, RequireReason: true},
		{Name: "prod", Match: map[string]string{"env": "prod"}, RequesterRoles: []string{"engineer"}, Roles: []string{"deploy"}, MaxDuration: 4 * time.Hour, Approvals: 1, RequireReason: true},
		{Name: "staging", Match: map[string]string{"env": "staging"}, RequesterRoles: []string{"engineer"}, Roles: []string{"deploy"}, MaxDuration: 8 * time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	n := 0
	store, log := memory.New(), memory.NewAuditLog()
	svc := grants.NewService(grants.Deps{
		Requests: store, Grants: store, Resources: inv, Policy: rules, Audit: audit.NewChain(log),
		NewID: func(p string) string { n++; return fmt.Sprintf("%s_%d", p, n) },
		Now:   func() time.Time { return now },
	})
	return fixture{svc: svc, log: log, clock: &now}
}

func TestStagingAutoApproves(t *testing.T) {
	f := newFixture(t)
	req, g, err := f.svc.Request(context.Background(), alice, grants.NewRequest{ResourceID: "stg-api-1", Role: "deploy", Duration: 8 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != domain.StatusApproved || g == nil {
		t.Fatalf("want approved with grant, got %s, %v", req.Status, g)
	}
	if !g.EndsAt.Equal(f.clock.Add(8 * time.Hour)) {
		t.Fatalf("grant ends at %s", g.EndsAt)
	}
}

func TestProdNeedsApprovalAndBlocksSelfApproval(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req, g, err := f.svc.Request(ctx, bob, grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: 2 * time.Hour, Reason: "INC-482"})
	if err != nil || g != nil || req.Status != domain.StatusPending {
		t.Fatalf("want pending, got %v %v %v", req.Status, g, err)
	}
	if _, _, err := f.svc.Approve(ctx, bob, req.ID, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("self-approval: want forbidden, got %v", err)
	}
	if _, _, err := f.svc.Approve(ctx, eve, req.ID, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("non-approver: want forbidden, got %v", err)
	}
	req, g, err = f.svc.Approve(ctx, carol, req.ID, "ok")
	if err != nil || g == nil || req.Status != domain.StatusApproved {
		t.Fatalf("want approved with grant, got %v %v %v", req.Status, g, err)
	}
	if _, _, err := f.svc.Approve(ctx, carol, req.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("approve twice: want conflict, got %v", err)
	}
}

func TestTwoApproversNeeded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req, _, err := f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "prod-db-1", Role: "deploy", Duration: time.Hour, Reason: "migration"})
	if err != nil {
		t.Fatal(err)
	}
	req, g, err := f.svc.Approve(ctx, bob, req.ID, "")
	if err != nil || g != nil || req.Status != domain.StatusPending {
		t.Fatalf("after one approval want pending, got %v %v %v", req.Status, g, err)
	}
	if _, _, err := f.svc.Approve(ctx, bob, req.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("same approver twice: want conflict, got %v", err)
	}
	req, g, err = f.svc.Approve(ctx, carol, req.ID, "")
	if err != nil || g == nil || req.Status != domain.StatusApproved {
		t.Fatalf("after two approvals want approved, got %v %v %v", req.Status, g, err)
	}
}

func TestRequestValidation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cases := []struct {
		name string
		in   grants.NewRequest
		want error
	}{
		{"missing reason on prod", grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: time.Hour}, domain.ErrInvalidArgument},
		{"too long", grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: 5 * time.Hour, Reason: "x"}, domain.ErrForbidden},
		{"unknown role", grants.NewRequest{ResourceID: "prod-api-1", Role: "root", Duration: time.Hour, Reason: "x"}, domain.ErrForbidden},
		{"unknown resource", grants.NewRequest{ResourceID: "nope", Role: "deploy", Duration: time.Hour}, domain.ErrNotFound},
		{"zero duration", grants.NewRequest{ResourceID: "stg-api-1", Role: "deploy"}, domain.ErrInvalidArgument},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, err := f.svc.Request(ctx, alice, c.in); !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
}

func TestDeny(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req, _, _ := f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: time.Hour, Reason: "x"})
	req, err := f.svc.Deny(ctx, carol, req.ID, "use staging")
	if err != nil || req.Status != domain.StatusDenied {
		t.Fatalf("want denied, got %v %v", req.Status, err)
	}
	if _, _, err := f.svc.Approve(ctx, bob, req.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("approve after deny: want conflict, got %v", err)
	}
}

func TestExpiryAndRevoke(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, g, err := f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "stg-api-1", Role: "deploy", Duration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if active, _ := f.svc.ActiveGrants(ctx, alice); len(active) != 1 {
		t.Fatalf("want 1 active grant, got %d", len(active))
	}
	if _, err := f.svc.Revoke(ctx, eve, g.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("other engineer revoking: want forbidden, got %v", err)
	}
	if _, err := f.svc.Revoke(ctx, carol, g.ID); err != nil {
		t.Fatal(err)
	}
	if active, _ := f.svc.ActiveGrants(ctx, alice); len(active) != 0 {
		t.Fatalf("revoked grant still active")
	}
	if _, err := f.svc.Revoke(ctx, carol, g.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("revoke twice: want conflict, got %v", err)
	}

	_, _, _ = f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "stg-api-1", Role: "deploy", Duration: time.Hour})
	*f.clock = f.clock.Add(time.Hour)
	if active, _ := f.svc.ActiveGrants(ctx, alice); len(active) != 0 {
		t.Fatalf("grant still active at its end time")
	}
}

func TestEveryStepIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req, _, _ := f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: time.Hour, Reason: "x"})
	_, g, _ := f.svc.Approve(ctx, carol, req.ID, "")
	_, _ = f.svc.Revoke(ctx, alice, g.ID)

	events, _ := f.log.Events(ctx)
	var actions []string
	for _, e := range events {
		actions = append(actions, e.Action)
	}
	want := []string{"request.created", "request.approved", "grant.created", "grant.revoked"}
	if fmt.Sprint(actions) != fmt.Sprint(want) {
		t.Fatalf("audit actions = %v, want %v", actions, want)
	}
	if err := audit.Verify(events); err != nil {
		t.Fatal(err)
	}
}

func TestPendingRequestsNeedsApproverRole(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, _, _ = f.svc.Request(ctx, alice, grants.NewRequest{ResourceID: "prod-api-1", Role: "deploy", Duration: time.Hour, Reason: "x"})
	if _, err := f.svc.PendingRequests(ctx, eve); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("want forbidden, got %v", err)
	}
	reqs, err := f.svc.PendingRequests(ctx, carol)
	if err != nil || len(reqs) != 1 {
		t.Fatalf("want 1 pending, got %d %v", len(reqs), err)
	}
}
