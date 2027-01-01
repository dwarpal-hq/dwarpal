// Package grants owns the access request and grant lifecycle:
// request, approve, deny, revoke and listing active grants.
//
// State machine for a request:
//
//	pending --approve (enough approvals)--> approved (a grant is created)
//	pending --deny--> denied
//	approved --revoke--> revoked
//
// A grant expires on its own when EndsAt passes; Grant.ActiveAt is the
// single check for "may this user connect now".
package grants

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// RequestRepository stores access requests. Update applies fn atomically:
// adapters must hold a lock (or row lock) for the duration of fn.
type RequestRepository interface {
	CreateRequest(ctx context.Context, r domain.AccessRequest) error
	GetRequest(ctx context.Context, id string) (domain.AccessRequest, error)
	UpdateRequest(ctx context.Context, id string, fn func(*domain.AccessRequest) error) (domain.AccessRequest, error)
	ListRequests(ctx context.Context, status domain.RequestStatus) ([]domain.AccessRequest, error)
}

// GrantRepository stores grants. Update has the same atomicity contract as
// RequestRepository.UpdateRequest.
type GrantRepository interface {
	CreateGrant(ctx context.Context, g domain.Grant) error
	GetGrant(ctx context.Context, id string) (domain.Grant, error)
	UpdateGrant(ctx context.Context, id string, fn func(*domain.Grant) error) (domain.Grant, error)
	ListGrantsByUser(ctx context.Context, userID string) ([]domain.Grant, error)
}

// ResourceFinder looks up a resource by id.
type ResourceFinder interface {
	Resource(ctx context.Context, id string) (domain.Resource, error)
}

// PolicyDecider evaluates a request against policy.
type PolicyDecider interface {
	Decide(p domain.Principal, res domain.Resource, role string, d time.Duration) domain.PolicyDecision
}

// AuditWriter records audit events.
type AuditWriter interface {
	Write(ctx context.Context, e domain.AuditEvent) error
}

// Deps are the collaborators a Service needs. All are required.
type Deps struct {
	Requests  RequestRepository
	Grants    GrantRepository
	Resources ResourceFinder
	Policy    PolicyDecider
	Audit     AuditWriter
	NewID     func(prefix string) string
	Now       func() time.Time
}

// Service implements the grant lifecycle.
type Service struct {
	d Deps
}

// NewService returns a Service. It panics if a dependency is missing,
// because that is a wiring bug in main, not a runtime condition.
func NewService(d Deps) *Service {
	if d.Requests == nil || d.Grants == nil || d.Resources == nil || d.Policy == nil || d.Audit == nil || d.NewID == nil || d.Now == nil {
		panic("grants: missing dependency")
	}
	return &Service{d: d}
}

// NewRequest is the input to Request.
type NewRequest struct {
	ResourceID string
	Role       string
	Duration   time.Duration
	Reason     string
}

// Request creates an access request. If policy needs no approvals the
// request is approved and a grant is returned immediately.
func (s *Service) Request(ctx context.Context, p domain.Principal, in NewRequest) (domain.AccessRequest, *domain.Grant, error) {
	if in.Duration <= 0 || in.Role == "" || in.ResourceID == "" {
		return domain.AccessRequest{}, nil, fmt.Errorf("%w: resource, role and a positive duration are required", domain.ErrInvalidArgument)
	}
	res, err := s.d.Resources.Resource(ctx, in.ResourceID)
	if err != nil {
		return domain.AccessRequest{}, nil, err
	}
	dec := s.d.Policy.Decide(p, res, in.Role, in.Duration)
	if !dec.Allowed {
		return domain.AccessRequest{}, nil, fmt.Errorf("%w: %s", domain.ErrForbidden, dec.Why)
	}
	if dec.RequireReason && strings.TrimSpace(in.Reason) == "" {
		return domain.AccessRequest{}, nil, fmt.Errorf("%w: policy %q requires a reason", domain.ErrInvalidArgument, dec.Rule)
	}

	req := domain.AccessRequest{
		ID:                s.d.NewID("req"),
		UserID:            p.UserID,
		ResourceID:        res.ID,
		Role:              in.Role,
		Duration:          in.Duration,
		Reason:            in.Reason,
		Status:            domain.StatusPending,
		RequiredApprovals: dec.RequiredApprovals,
		CreatedAt:         s.d.Now(),
	}
	if err := s.d.Requests.CreateRequest(ctx, req); err != nil {
		return domain.AccessRequest{}, nil, err
	}
	if err := s.audit(ctx, p.UserID, "request.created", req.ID, map[string]any{
		"resource": res.ID, "role": in.Role, "duration": in.Duration.String(), "reason": in.Reason, "policy": dec.Rule,
	}); err != nil {
		return domain.AccessRequest{}, nil, err
	}
	if dec.RequiredApprovals > 0 {
		return req, nil, nil
	}

	req, err = s.d.Requests.UpdateRequest(ctx, req.ID, func(r *domain.AccessRequest) error {
		r.Status = domain.StatusApproved
		return nil
	})
	if err != nil {
		return domain.AccessRequest{}, nil, err
	}
	g, err := s.issueGrant(ctx, "policy:"+dec.Rule, req)
	if err != nil {
		return domain.AccessRequest{}, nil, err
	}
	return req, &g, nil
}

// Approve records an approval. When the request has enough approvals it
// becomes approved and the new grant is returned.
func (s *Service) Approve(ctx context.Context, approver domain.Principal, requestID, comment string) (domain.AccessRequest, *domain.Grant, error) {
	return s.decide(ctx, approver, requestID, comment, true)
}

// Deny rejects a pending request.
func (s *Service) Deny(ctx context.Context, approver domain.Principal, requestID, comment string) (domain.AccessRequest, error) {
	req, _, err := s.decide(ctx, approver, requestID, comment, false)
	return req, err
}

func (s *Service) decide(ctx context.Context, approver domain.Principal, requestID, comment string, approve bool) (domain.AccessRequest, *domain.Grant, error) {
	if !approver.HasRole(domain.RoleApprover) && !approver.HasRole(domain.RoleAdmin) {
		return domain.AccessRequest{}, nil, fmt.Errorf("%w: approver or admin role required", domain.ErrForbidden)
	}
	now := s.d.Now()
	becameApproved := false
	req, err := s.d.Requests.UpdateRequest(ctx, requestID, func(r *domain.AccessRequest) error {
		if r.Status != domain.StatusPending {
			return fmt.Errorf("%w: request is %s", domain.ErrConflict, r.Status)
		}
		if r.UserID == approver.UserID {
			return fmt.Errorf("%w: you cannot approve or deny your own request", domain.ErrForbidden)
		}
		for _, a := range r.Approvals {
			if a.ApproverID == approver.UserID {
				return fmt.Errorf("%w: you already decided on this request", domain.ErrConflict)
			}
		}
		r.Approvals = append(r.Approvals, domain.Approval{ApproverID: approver.UserID, Approved: approve, At: now, Comment: comment})
		if !approve {
			r.Status = domain.StatusDenied
			return nil
		}
		if countApproved(r.Approvals) >= r.RequiredApprovals {
			r.Status = domain.StatusApproved
			becameApproved = true
		}
		return nil
	})
	if err != nil {
		return domain.AccessRequest{}, nil, err
	}

	action := "request.approved"
	if !approve {
		action = "request.denied"
	}
	if err := s.audit(ctx, approver.UserID, action, req.ID, map[string]any{"comment": comment}); err != nil {
		return domain.AccessRequest{}, nil, err
	}
	if !becameApproved {
		return req, nil, nil
	}
	g, err := s.issueGrant(ctx, approver.UserID, req)
	if err != nil {
		return domain.AccessRequest{}, nil, err
	}
	return req, &g, nil
}

// Revoke ends a grant early. The grant's owner, approvers and admins may
// revoke.
func (s *Service) Revoke(ctx context.Context, p domain.Principal, grantID string) (domain.Grant, error) {
	now := s.d.Now()
	g, err := s.d.Grants.UpdateGrant(ctx, grantID, func(g *domain.Grant) error {
		if g.UserID != p.UserID && !p.HasRole(domain.RoleApprover) && !p.HasRole(domain.RoleAdmin) {
			return fmt.Errorf("%w: not allowed to revoke this grant", domain.ErrForbidden)
		}
		if !g.ActiveAt(now) {
			return fmt.Errorf("%w: grant is not active", domain.ErrConflict)
		}
		g.RevokedAt = &now
		return nil
	})
	if err != nil {
		return domain.Grant{}, err
	}
	if _, err := s.d.Requests.UpdateRequest(ctx, g.RequestID, func(r *domain.AccessRequest) error {
		r.Status = domain.StatusRevoked
		return nil
	}); err != nil {
		return domain.Grant{}, err
	}
	if err := s.audit(ctx, p.UserID, "grant.revoked", g.ID, nil); err != nil {
		return domain.Grant{}, err
	}
	return g, nil
}

// ActiveGrants lists the caller's grants that allow access now.
func (s *Service) ActiveGrants(ctx context.Context, p domain.Principal) ([]domain.Grant, error) {
	all, err := s.d.Grants.ListGrantsByUser(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	now := s.d.Now()
	active := make([]domain.Grant, 0, len(all))
	for _, g := range all {
		if g.ActiveAt(now) {
			active = append(active, g)
		}
	}
	return active, nil
}

// PendingRequests lists requests waiting for a decision. Only approvers
// and admins may see them.
func (s *Service) PendingRequests(ctx context.Context, p domain.Principal) ([]domain.AccessRequest, error) {
	if !p.HasRole(domain.RoleApprover) && !p.HasRole(domain.RoleAdmin) {
		return nil, fmt.Errorf("%w: approver or admin role required", domain.ErrForbidden)
	}
	return s.d.Requests.ListRequests(ctx, domain.StatusPending)
}

func (s *Service) issueGrant(ctx context.Context, actor string, req domain.AccessRequest) (domain.Grant, error) {
	now := s.d.Now()
	g := domain.Grant{
		ID:         s.d.NewID("grt"),
		RequestID:  req.ID,
		UserID:     req.UserID,
		ResourceID: req.ResourceID,
		Role:       req.Role,
		StartsAt:   now,
		EndsAt:     now.Add(req.Duration),
	}
	if err := s.d.Grants.CreateGrant(ctx, g); err != nil {
		return domain.Grant{}, err
	}
	if err := s.audit(ctx, actor, "grant.created", g.ID, map[string]any{
		"request": req.ID, "user": g.UserID, "resource": g.ResourceID, "role": g.Role, "ends_at": g.EndsAt,
	}); err != nil {
		return domain.Grant{}, err
	}
	return g, nil
}

func (s *Service) audit(ctx context.Context, actor, action, target string, payload map[string]any) error {
	return s.d.Audit.Write(ctx, domain.AuditEvent{Time: s.d.Now(), Actor: actor, Action: action, Target: target, Payload: payload})
}

func countApproved(as []domain.Approval) int {
	n := 0
	for _, a := range as {
		if a.Approved {
			n++
		}
	}
	return n
}
