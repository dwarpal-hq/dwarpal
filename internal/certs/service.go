// Package certs hands out credentials for an active grant. It checks that
// the caller owns the grant, picks the Unix login for the grant's role, asks
// the CA to sign, and records the serial on the grant and in the audit log.
package certs

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// GrantStore reads a grant and records issued certificate serials.
type GrantStore interface {
	GetGrant(ctx context.Context, id string) (domain.Grant, error)
	UpdateGrant(ctx context.Context, id string, fn func(*domain.Grant) error) (domain.Grant, error)
}

// ResourceFinder looks up a resource by id.
type ResourceFinder interface {
	Resource(ctx context.Context, id string) (domain.Resource, error)
}

// SSHIssuer signs an SSH user certificate for a grant.
type SSHIssuer interface {
	IssueSSH(ctx context.Context, g domain.Grant, login string, pub ssh.PublicKey) (domain.IssuedSSH, error)
}

// AuditWriter records audit events.
type AuditWriter interface {
	Write(ctx context.Context, e domain.AuditEvent) error
}

// Service issues certificates for grants.
type Service struct {
	grants    GrantStore
	resources ResourceFinder
	ssh       SSHIssuer
	audit     AuditWriter
	now       func() time.Time
}

// NewService wires a Service.
func NewService(g GrantStore, r ResourceFinder, s SSHIssuer, a AuditWriter, now func() time.Time) *Service {
	return &Service{grants: g, resources: r, ssh: s, audit: a, now: now}
}

// SSHCert is the result of IssueSSH.
type SSHCert struct {
	Certificate string    `json:"certificate"` // authorized_keys format
	Login       string    `json:"login"`
	Address     string    `json:"address"`
	ExpiresAt   time.Time `json:"expires_at"` // certificate expiry, short-lived; fetch a new one per connection
}

// IssueSSH signs the caller's public key (authorized_keys format) for one
// of their own active grants on an SSH resource.
func (s *Service) IssueSSH(ctx context.Context, p domain.Principal, grantID, publicKey string) (SSHCert, error) {
	g, err := s.grants.GetGrant(ctx, grantID)
	if err != nil {
		return SSHCert{}, err
	}
	if g.UserID != p.UserID {
		return SSHCert{}, fmt.Errorf("%w: grant belongs to another user", domain.ErrForbidden)
	}
	if !g.ActiveAt(s.now()) {
		return SSHCert{}, fmt.Errorf("%w: grant is not active", domain.ErrForbidden)
	}
	res, err := s.resources.Resource(ctx, g.ResourceID)
	if err != nil {
		return SSHCert{}, err
	}
	if res.Kind != domain.KindSSH {
		return SSHCert{}, fmt.Errorf("%w: resource %s is not an SSH resource", domain.ErrInvalidArgument, res.ID)
	}
	login, ok := res.Logins[g.Role]
	if !ok {
		return SSHCert{}, fmt.Errorf("%w: role %q has no login on %s", domain.ErrInvalidArgument, g.Role, res.ID)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return SSHCert{}, fmt.Errorf("%w: public key: %w", domain.ErrInvalidArgument, err)
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return SSHCert{}, fmt.Errorf("%w: send a plain public key, not a certificate", domain.ErrInvalidArgument)
	}

	issued, err := s.ssh.IssueSSH(ctx, g, login, pub)
	if err != nil {
		return SSHCert{}, err
	}
	if _, err := s.grants.UpdateGrant(ctx, g.ID, func(g *domain.Grant) error {
		g.CertSerial = append(g.CertSerial, issued.Serial)
		return nil
	}); err != nil {
		return SSHCert{}, err
	}
	if err := s.audit.Write(ctx, domain.AuditEvent{
		Time: s.now(), Actor: p.UserID, Action: "cert.issued", Target: g.ID,
		Payload: map[string]any{"type": "ssh", "serial": fmt.Sprint(issued.Serial), "valid_before": issued.ValidBefore, "login": login, "resource": res.ID, "fingerprint": ssh.FingerprintSHA256(pub)},
	}); err != nil {
		return SSHCert{}, err
	}
	return SSHCert{Certificate: issued.Certificate, Login: login, Address: res.Address, ExpiresAt: issued.ValidBefore}, nil
}
