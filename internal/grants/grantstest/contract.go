// Package grantstest holds the contract test suite every implementation of
// grants.RequestRepository and grants.GrantRepository must pass (Liskov
// substitution: the in-memory store and the Postgres store behave the same).
package grantstest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
	"github.com/dwarpal-hq/dwarpal/internal/grants"
)

// Repo is what the suite needs from a store.
type Repo interface {
	grants.RequestRepository
	grants.GrantRepository
}

// Run runs the contract suite. newRepo must return an empty store.
func Run(t *testing.T, newRepo func(t *testing.T) Repo) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("request round trip and not found", func(t *testing.T) {
		r := newRepo(t)
		in := domain.AccessRequest{ID: "r1", UserID: "u", ResourceID: "x", Role: "deploy", Duration: time.Hour, Status: domain.StatusPending, CreatedAt: t0}
		if err := r.CreateRequest(ctx, in); err != nil {
			t.Fatal(err)
		}
		if err := r.CreateRequest(ctx, in); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("duplicate create: want conflict, got %v", err)
		}
		got, err := r.GetRequest(ctx, "r1")
		if err != nil || got.ID != "r1" || got.Duration != time.Hour {
			t.Fatalf("got %+v, %v", got, err)
		}
		if _, err := r.GetRequest(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
	})

	t.Run("failed update stores nothing", func(t *testing.T) {
		r := newRepo(t)
		_ = r.CreateRequest(ctx, domain.AccessRequest{ID: "r1", Status: domain.StatusPending, CreatedAt: t0})
		boom := errors.New("boom")
		_, err := r.UpdateRequest(ctx, "r1", func(a *domain.AccessRequest) error {
			a.Status = domain.StatusApproved
			a.Approvals = append(a.Approvals, domain.Approval{ApproverID: "x"})
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("want boom, got %v", err)
		}
		got, _ := r.GetRequest(ctx, "r1")
		if got.Status != domain.StatusPending || len(got.Approvals) != 0 {
			t.Fatalf("failed update leaked: %+v", got)
		}
	})

	t.Run("list by status oldest first", func(t *testing.T) {
		r := newRepo(t)
		_ = r.CreateRequest(ctx, domain.AccessRequest{ID: "b", Status: domain.StatusPending, CreatedAt: t0.Add(time.Minute)})
		_ = r.CreateRequest(ctx, domain.AccessRequest{ID: "a", Status: domain.StatusPending, CreatedAt: t0})
		_ = r.CreateRequest(ctx, domain.AccessRequest{ID: "c", Status: domain.StatusDenied, CreatedAt: t0})
		got, err := r.ListRequests(ctx, domain.StatusPending)
		if err != nil || len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})

	t.Run("grant round trip, update and list", func(t *testing.T) {
		r := newRepo(t)
		g := domain.Grant{ID: "g1", RequestID: "r1", UserID: "u", ResourceID: "x", Role: "deploy", StartsAt: t0, EndsAt: t0.Add(time.Hour)}
		if err := r.CreateGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		_ = r.CreateGrant(ctx, domain.Grant{ID: "g2", UserID: "other", StartsAt: t0, EndsAt: t0.Add(time.Hour)})
		now := t0.Add(time.Minute)
		if _, err := r.UpdateGrant(ctx, "g1", func(g *domain.Grant) error {
			g.RevokedAt = &now
			g.CertSerial = append(g.CertSerial, 42)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		got, err := r.GetGrant(ctx, "g1")
		if err != nil || got.RevokedAt == nil || !got.RevokedAt.Equal(now) || len(got.CertSerial) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		list, err := r.ListGrantsByUser(ctx, "u")
		if err != nil || len(list) != 1 || list[0].ID != "g1" {
			t.Fatalf("list got %+v, %v", list, err)
		}
		if _, err := r.GetGrant(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
	})

	t.Run("returned values are copies", func(t *testing.T) {
		r := newRepo(t)
		_ = r.CreateRequest(ctx, domain.AccessRequest{ID: "r1", Approvals: []domain.Approval{{ApproverID: "a"}}, CreatedAt: t0})
		got, _ := r.GetRequest(ctx, "r1")
		got.Approvals[0].ApproverID = "mutated"
		again, _ := r.GetRequest(ctx, "r1")
		if again.Approvals[0].ApproverID != "a" {
			t.Fatal("caller mutation leaked into the store")
		}
	})
}
