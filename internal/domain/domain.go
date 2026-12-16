// Package domain holds the core types shared by every Dwarpal component.
// It has no dependencies on storage, transport or crypto packages, so any
// package may import it without pulling in infrastructure.
package domain

import (
	"errors"
	"time"
)

// Sentinel errors. Adapters translate them into transport codes.
var (
	ErrNotFound        = errors.New("not found")
	ErrInvalidArgument = errors.New("invalid argument")
	ErrForbidden       = errors.New("forbidden")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
)

// ResourceKind is the protocol family of a resource.
type ResourceKind string

// Resource kinds supported by the product. Only SSH is served in milestone 1.
const (
	KindSSH      ResourceKind = "ssh"
	KindK8s      ResourceKind = "k8s"
	KindPostgres ResourceKind = "postgres"
)

// Resource is something a user can request access to.
type Resource struct {
	ID     string            `json:"id"`
	Kind   ResourceKind      `json:"kind"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	// Address is host:port for SSH targets. It is used directly until the
	// gateway and agent tunnel replace direct connections.
	Address string `json:"address,omitempty"`
	// Logins maps a Dwarpal role (e.g. "deploy") to the Unix login it
	// grants on this resource (e.g. "ubuntu").
	Logins map[string]string `json:"logins,omitempty"`
}

// Principal is an authenticated caller.
type Principal struct {
	UserID string
	Email  string
	Roles  []string // admin, engineer, approver, auditor
}

// HasRole reports whether the principal holds the given product role.
func (p Principal) HasRole(role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Product roles.
const (
	RoleAdmin    = "admin"
	RoleEngineer = "engineer"
	RoleApprover = "approver"
	RoleAuditor  = "auditor"
)

// RequestStatus is the state of an access request.
type RequestStatus string

// Request states. Transitions are enforced by the grants package.
const (
	StatusPending  RequestStatus = "pending"
	StatusApproved RequestStatus = "approved"
	StatusDenied   RequestStatus = "denied"
	StatusExpired  RequestStatus = "expired"
	StatusRevoked  RequestStatus = "revoked"
)

// Approval is one approver's decision on a request.
type Approval struct {
	ApproverID string    `json:"approver_id"`
	Approved   bool      `json:"approved"`
	At         time.Time `json:"at"`
	Comment    string    `json:"comment,omitempty"`
}

// AccessRequest is an engineer's ask for time-boxed access.
type AccessRequest struct {
	ID                string        `json:"id"`
	UserID            string        `json:"user_id"`
	ResourceID        string        `json:"resource_id"`
	Role              string        `json:"role"`
	Duration          time.Duration `json:"duration"`
	Reason            string        `json:"reason"`
	Status            RequestStatus `json:"status"`
	RequiredApprovals int           `json:"required_approvals"`
	Approvals         []Approval    `json:"approvals"`
	CreatedAt         time.Time     `json:"created_at"`
}

// Grant is approved, time-boxed access. It is the source of truth for
// "who has access to what right now".
type Grant struct {
	ID         string     `json:"id"`
	RequestID  string     `json:"request_id"`
	UserID     string     `json:"user_id"`
	ResourceID string     `json:"resource_id"`
	Role       string     `json:"role"`
	StartsAt   time.Time  `json:"starts_at"`
	EndsAt     time.Time  `json:"ends_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CertSerial []uint64   `json:"cert_serials,omitempty"`
}

// ActiveAt reports whether the grant allows access at t.
func (g Grant) ActiveAt(t time.Time) bool {
	if g.RevokedAt != nil {
		return false
	}
	return !t.Before(g.StartsAt) && t.Before(g.EndsAt)
}

// PolicyDecision is the outcome of evaluating an access request against
// policy. It lives here so the grants core does not depend on any one
// policy engine.
type PolicyDecision struct {
	Allowed bool
	// RequiredApprovals is 0 for auto-approve.
	RequiredApprovals int
	MaxDuration       time.Duration
	RequireReason     bool
	Rule              string // name of the matching rule, for the audit trail
	Why               string // human-readable reason when not allowed
}

// AuditEvent is one append-only audit record. Seq, PrevHash and Hash are
// filled in by the audit writer.
type AuditEvent struct {
	Seq      uint64         `json:"seq"`
	Time     time.Time      `json:"ts"`
	Actor    string         `json:"actor"`
	Action   string         `json:"action"`
	Target   string         `json:"target"`
	Payload  map[string]any `json:"payload,omitempty"`
	PrevHash string         `json:"prev_hash"`
	Hash     string         `json:"hash"`
}

// IssuedSSH is a signed SSH user certificate.
type IssuedSSH struct {
	Certificate string // authorized_keys format
	Serial      uint64
	ValidBefore time.Time
}
