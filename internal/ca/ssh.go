// Package ca issues short-lived certificates bound to grants. Milestone 1
// has the SSH user CA; X.509 for Kubernetes and Postgres comes later as a
// separate issuer.
package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// ClockSkew backdates ValidAfter so a target whose clock is slightly behind
// still accepts a fresh certificate.
const ClockSkew = 2 * time.Minute

// MaxCertTTL caps each certificate's lifetime even when the grant is longer.
// The CLI fetches a fresh certificate for every connection, so a short TTL
// costs nothing and limits how long a revoked grant's certificate can open
// new sessions.
const MaxCertTTL = 10 * time.Minute

// SSHUserCA signs OpenSSH user certificates.
type SSHUserCA struct {
	signer ssh.Signer
	now    func() time.Time
}

// NewSSHUserCA wraps an existing signer.
func NewSSHUserCA(signer ssh.Signer, now func() time.Time) *SSHUserCA {
	return &SSHUserCA{signer: signer, now: now}
}

// LoadOrCreateSSHUserCA reads an OpenSSH private key from path, or creates
// a new Ed25519 key there (mode 0600) if the file does not exist.
//
// The key is stored unencrypted in milestone 1; encryption with a master
// key and KMS backing are tracked in the spec's security requirements.
func LoadOrCreateSSHUserCA(path string, now func() time.Time) (*SSHUserCA, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, fmt.Errorf("ca: generate key: %w", gerr)
		}
		block, merr := ssh.MarshalPrivateKey(priv, "dwarpal-ssh-user-ca")
		if merr != nil {
			return nil, fmt.Errorf("ca: marshal key: %w", merr)
		}
		b = pem.EncodeToMemory(block)
		if werr := os.WriteFile(path, b, 0o600); werr != nil {
			return nil, fmt.Errorf("ca: write key: %w", werr)
		}
	} else if err != nil {
		return nil, fmt.Errorf("ca: read key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("ca: parse key: %w", err)
	}
	return NewSSHUserCA(signer, now), nil
}

// PublicKey returns the CA public key in authorized_keys format, the line
// targets put in sshd's TrustedUserCAKeys file.
func (c *SSHUserCA) PublicKey() string {
	return string(ssh.MarshalAuthorizedKey(c.signer.PublicKey()))
}

// IssueSSH signs pub for the given Unix login, valid until the grant ends
// or MaxCertTTL passes, whichever is first.
func (c *SSHUserCA) IssueSSH(_ context.Context, g domain.Grant, login string, pub ssh.PublicKey) (domain.IssuedSSH, error) {
	now := c.now()
	if !g.ActiveAt(now) {
		return domain.IssuedSSH{}, fmt.Errorf("%w: grant is not active", domain.ErrForbidden)
	}
	if login == "" {
		return domain.IssuedSSH{}, fmt.Errorf("%w: login is required", domain.ErrInvalidArgument)
	}
	serial, err := randomSerial()
	if err != nil {
		return domain.IssuedSSH{}, err
	}
	validBefore := g.EndsAt
	if limit := now.Add(MaxCertTTL); limit.Before(validBefore) {
		validBefore = limit
	}
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           fmt.Sprintf("dwarpal:grant=%s:user=%s", g.ID, g.UserID),
		ValidPrincipals: []string{login},
		ValidAfter:      uint64(now.Add(-ClockSkew).Unix()), //nolint:gosec // G115: Unix time after 1970 is positive
		ValidBefore:     uint64(validBefore.Unix()),         //nolint:gosec // G115: same
		Permissions: ssh.Permissions{
			// Port, agent and X11 forwarding stay off: every byte should go
			// through a recorded PTY once the gateway is in place.
			Extensions: map[string]string{"permit-pty": ""},
		},
	}
	if err := cert.SignCert(rand.Reader, c.signer); err != nil {
		return domain.IssuedSSH{}, fmt.Errorf("ca: sign: %w", err)
	}
	return domain.IssuedSSH{Certificate: string(ssh.MarshalAuthorizedKey(cert)), Serial: serial, ValidBefore: validBefore.Truncate(time.Second)}, nil
}

func randomSerial() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("ca: serial: %w", err)
	}
	return binary.BigEndian.Uint64(b[:]), nil
}
