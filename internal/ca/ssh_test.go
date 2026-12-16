package ca_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dwarpal-hq/dwarpal/internal/ca"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

func userKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestIssuedCertIsAcceptedOnlyWhileGrantIsValid(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	c, err := ca.LoadOrCreateSSHUserCA(filepath.Join(t.TempDir(), "ca"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	g := domain.Grant{ID: "g1", UserID: "alice", StartsAt: now, EndsAt: now.Add(5 * time.Minute)}
	issued, err := c.IssueSSH(context.Background(), g, "ubuntu", userKey(t))
	if err != nil {
		t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(issued.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert := pk.(*ssh.Certificate)
	if cert.Serial != issued.Serial {
		t.Fatalf("serial mismatch: %d vs %d", cert.Serial, issued.Serial)
	}
	if _, ok := cert.Extensions["permit-port-forwarding"]; ok {
		t.Fatal("port forwarding must be off")
	}

	caPub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(c.PublicKey()))
	checkAt := func(at time.Time) *ssh.CertChecker {
		return &ssh.CertChecker{
			IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(caPub.Marshal()) },
			Clock:           func() time.Time { return at },
		}
	}
	addr := &net.TCPAddr{}
	if _, err := checkAt(now.Add(3*time.Minute)).Authenticate(connMeta{"ubuntu", addr}, cert); err != nil {
		t.Fatalf("valid cert rejected: %v", err)
	}
	if _, err := checkAt(now.Add(3*time.Minute)).Authenticate(connMeta{"root", addr}, cert); err == nil {
		t.Fatal("cert accepted for a login it was not issued for")
	}
	if cert.ValidBefore != uint64(g.EndsAt.Unix()) {
		t.Fatalf("short grant: cert must end with the grant, got %d", cert.ValidBefore)
	}
	if _, err := checkAt(now.Add(6*time.Minute)).Authenticate(connMeta{"ubuntu", addr}, cert); err == nil {
		t.Fatal("cert accepted after the grant ended")
	}
}

func TestCertTTLIsCappedForLongGrants(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	c, _ := ca.LoadOrCreateSSHUserCA(filepath.Join(t.TempDir(), "ca"), func() time.Time { return now })
	g := domain.Grant{ID: "g1", StartsAt: now, EndsAt: now.Add(4 * time.Hour)}
	issued, err := c.IssueSSH(context.Background(), g, "ubuntu", userKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if !issued.ValidBefore.Equal(now.Add(ca.MaxCertTTL)) {
		t.Fatalf("valid before %s, want %s", issued.ValidBefore, now.Add(ca.MaxCertTTL))
	}
}

func TestRefusesInactiveGrant(t *testing.T) {
	now := time.Now()
	c, _ := ca.LoadOrCreateSSHUserCA(filepath.Join(t.TempDir(), "ca"), func() time.Time { return now })
	revoked := now
	cases := []domain.Grant{
		{ID: "expired", StartsAt: now.Add(-2 * time.Hour), EndsAt: now.Add(-time.Hour)},
		{ID: "revoked", StartsAt: now, EndsAt: now.Add(time.Hour), RevokedAt: &revoked},
	}
	for _, g := range cases {
		if _, err := c.IssueSSH(context.Background(), g, "ubuntu", userKey(t)); !errors.Is(err, domain.ErrForbidden) {
			t.Errorf("%s: want forbidden, got %v", g.ID, err)
		}
	}
}

func TestKeyIsPersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca")
	a, err := ca.LoadOrCreateSSHUserCA(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.LoadOrCreateSSHUserCA(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("CA key changed between loads")
	}
}

type connMeta struct {
	user string
	addr net.Addr
}

func (c connMeta) User() string          { return c.user }
func (c connMeta) SessionID() []byte     { return nil }
func (c connMeta) ClientVersion() []byte { return nil }
func (c connMeta) ServerVersion() []byte { return nil }
func (c connMeta) RemoteAddr() net.Addr  { return c.addr }
func (c connMeta) LocalAddr() net.Addr   { return c.addr }
