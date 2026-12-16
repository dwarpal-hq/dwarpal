// Package memory provides in-memory repositories for requests and grants.
// They back tests and the single-node dev mode; the Postgres adapter in
// internal/store/postgres replaces them in production.
package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// Store holds requests and grants in maps guarded by one mutex. Update
// functions run under the lock, which gives the atomicity the grants
// package requires.
type Store struct {
	mu       sync.Mutex
	requests map[string]domain.AccessRequest
	grants   map[string]domain.Grant
}

// New returns an empty Store.
func New() *Store {
	return &Store{requests: map[string]domain.AccessRequest{}, grants: map[string]domain.Grant{}}
}

// CreateRequest stores a new request.
func (s *Store) CreateRequest(_ context.Context, r domain.AccessRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.requests[r.ID]; ok {
		return fmt.Errorf("%w: request %s exists", domain.ErrConflict, r.ID)
	}
	s.requests[r.ID] = cloneRequest(r)
	return nil
}

// GetRequest returns a request by id.
func (s *Store) GetRequest(_ context.Context, id string) (domain.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return domain.AccessRequest{}, fmt.Errorf("%w: request %s", domain.ErrNotFound, id)
	}
	return cloneRequest(r), nil
}

// UpdateRequest applies fn atomically. If fn fails nothing is stored.
func (s *Store) UpdateRequest(_ context.Context, id string, fn func(*domain.AccessRequest) error) (domain.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return domain.AccessRequest{}, fmt.Errorf("%w: request %s", domain.ErrNotFound, id)
	}
	r = cloneRequest(r)
	if err := fn(&r); err != nil {
		return domain.AccessRequest{}, err
	}
	s.requests[id] = r
	return cloneRequest(r), nil
}

// ListRequests returns requests with the given status, oldest first.
func (s *Store) ListRequests(_ context.Context, status domain.RequestStatus) ([]domain.AccessRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.AccessRequest
	for _, r := range s.requests {
		if r.Status == status {
			out = append(out, cloneRequest(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// CreateGrant stores a new grant.
func (s *Store) CreateGrant(_ context.Context, g domain.Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[g.ID]; ok {
		return fmt.Errorf("%w: grant %s exists", domain.ErrConflict, g.ID)
	}
	s.grants[g.ID] = cloneGrant(g)
	return nil
}

// GetGrant returns a grant by id.
func (s *Store) GetGrant(_ context.Context, id string) (domain.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return domain.Grant{}, fmt.Errorf("%w: grant %s", domain.ErrNotFound, id)
	}
	return cloneGrant(g), nil
}

// UpdateGrant applies fn atomically. If fn fails nothing is stored.
func (s *Store) UpdateGrant(_ context.Context, id string, fn func(*domain.Grant) error) (domain.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return domain.Grant{}, fmt.Errorf("%w: grant %s", domain.ErrNotFound, id)
	}
	g = cloneGrant(g)
	if err := fn(&g); err != nil {
		return domain.Grant{}, err
	}
	s.grants[id] = g
	return cloneGrant(g), nil
}

// ListGrantsByUser returns a user's grants, newest first.
func (s *Store) ListGrantsByUser(_ context.Context, userID string) ([]domain.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Grant
	for _, g := range s.grants {
		if g.UserID == userID {
			out = append(out, cloneGrant(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartsAt.After(out[j].StartsAt) })
	return out, nil
}

func cloneRequest(r domain.AccessRequest) domain.AccessRequest {
	r.Approvals = append([]domain.Approval(nil), r.Approvals...)
	return r
}

func cloneGrant(g domain.Grant) domain.Grant {
	g.CertSerial = append([]uint64(nil), g.CertSerial...)
	if g.RevokedAt != nil {
		t := *g.RevokedAt
		g.RevokedAt = &t
	}
	return g
}
