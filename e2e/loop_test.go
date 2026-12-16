// Package e2e runs the milestone 1 loop end to end, in process:
// request -> approve -> get SSH cert -> log in to an SSH server that trusts
// the Dwarpal CA -> revoke -> no new cert.
package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dwarpal-hq/dwarpal/internal/audit"
	"github.com/dwarpal-hq/dwarpal/internal/auth"
	"github.com/dwarpal-hq/dwarpal/internal/ca"
	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/cli"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
	"github.com/dwarpal-hq/dwarpal/internal/grants"
	"github.com/dwarpal-hq/dwarpal/internal/httpapi"
	"github.com/dwarpal-hq/dwarpal/internal/ids"
	"github.com/dwarpal-hq/dwarpal/internal/inventory"
	"github.com/dwarpal-hq/dwarpal/internal/policy"
	"github.com/dwarpal-hq/dwarpal/internal/store/memory"
)

const (
	aliceToken = "alice-token-0123456789abcdef"
	carolToken = "carol-token-0123456789abcdef"
)

func TestSSHAccessLoop(t *testing.T) {
	ctx := context.Background()
	sshCA, err := ca.LoadOrCreateSSHUserCA(filepath.Join(t.TempDir(), "ca"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	target := startSSHTarget(t, sshCA.PublicKey())

	srv, log := startServer(t, sshCA, target)
	alice := cli.NewClient(srv.URL, aliceToken, srv.Client())
	carol := cli.NewClient(srv.URL, carolToken, srv.Client())

	// Unauthenticated calls are refused.
	if _, err := cli.NewClient(srv.URL, "wrong-token-0123456789abcdef", srv.Client()).Me(ctx); !isStatus(err, 401) {
		t.Fatalf("want 401, got %v", err)
	}

	// 1. Alice requests prod access; it needs one approval.
	res, err := alice.Request(ctx, "prod-api-1", "deploy", 2*time.Hour, "INC-482 hotfix")
	if err != nil {
		t.Fatal(err)
	}
	if res.Grant != nil || res.Request.Status != domain.StatusPending {
		t.Fatalf("want pending, got %+v", res)
	}
	// Alice cannot approve her own request.
	if _, err := alice.Decide(ctx, res.Request.ID, true, ""); !isStatus(err, 403) {
		t.Fatalf("self-approval: want 403, got %v", err)
	}

	// 2. Carol approves.
	approved, err := carol.Decide(ctx, res.Request.ID, true, "go ahead")
	if err != nil {
		t.Fatal(err)
	}
	if approved.Grant == nil {
		t.Fatal("approval did not create a grant")
	}
	grantID := approved.Grant.ID

	// 3. Alice gets a certificate for a fresh key and logs in.
	signer, pubLine := newKey(t)
	cert, err := alice.IssueSSH(ctx, grantID, pubLine)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Login != "ubuntu" {
		t.Fatalf("login = %q", cert.Login)
	}
	// Carol cannot get a cert for Alice's grant.
	if _, err := carol.IssueSSH(ctx, grantID, pubLine); !isStatus(err, 403) {
		t.Fatalf("cert for someone else's grant: want 403, got %v", err)
	}
	out, err := sshRun(cert, signer)
	if err != nil {
		t.Fatalf("ssh with issued cert: %v", err)
	}
	if out != "hello ubuntu" {
		t.Fatalf("unexpected output %q", out)
	}

	// 4. Revoke: no new certs.
	if err := carol.Revoke(ctx, grantID); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.IssueSSH(ctx, grantID, pubLine); !isStatus(err, 403) {
		t.Fatalf("cert after revoke: want 403, got %v", err)
	}
	if gs, _ := alice.Grants(ctx); len(gs) != 0 {
		t.Fatalf("revoked grant still listed: %+v", gs)
	}

	// 5. The audit chain recorded every step and verifies.
	events, _ := log.Events(ctx)
	if err := audit.Verify(events); err != nil {
		t.Fatal(err)
	}
	if len(events) != 5 { // request.created, request.approved, grant.created, cert.issued, grant.revoked
		t.Fatalf("want 5 audit events, got %d", len(events))
	}
}

func startServer(t *testing.T, sshCA *ca.SSHUserCA, targetAddr string) (*httptest.Server, *memory.AuditLog) {
	t.Helper()
	inv, err := inventory.NewStatic([]domain.Resource{{
		ID: "prod-api-1", Kind: domain.KindSSH, Address: targetAddr,
		Labels: map[string]string{"env": "prod"}, Logins: map[string]string{"deploy": "ubuntu"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.NewRules([]policy.Rule{{
		Name: "prod", Match: map[string]string{"env": "prod"}, RequesterRoles: []string{"engineer"},
		Roles: []string{"deploy"}, MaxDuration: 4 * time.Hour, Approvals: 1, RequireReason: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	users, err := auth.NewStaticTokens([]auth.StaticUser{
		{Token: aliceToken, UserID: "alice", Email: "alice@example.com", Roles: []string{"engineer"}},
		{Token: carolToken, UserID: "carol", Email: "carol@example.com", Roles: []string{"approver"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	store, log := memory.New(), memory.NewAuditLog()
	chain := audit.NewChain(log)
	gs := grants.NewService(grants.Deps{Requests: store, Grants: store, Resources: inv, Policy: rules, Audit: chain, NewID: ids.New, Now: time.Now})
	cs := certs.NewService(store, inv, sshCA, chain, time.Now)
	h := httpapi.NewHandler(httpapi.Deps{
		Auth: users, Resources: inv, Requests: gs, Decisions: gs, Grants: gs, Certs: cs, SSHCA: sshCA,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, log
}

// startSSHTarget runs a minimal SSH server that, like sshd with
// TrustedUserCAKeys, accepts only certificates signed by the given CA.
func startSSHTarget(t *testing.T, caPubLine string) string {
	t.Helper()
	caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caPubLine))
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(caPub.Marshal()) }}
	cfg := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	hostSigner, _ := newKey(t)
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(c, cfg)
		}
	}()
	return ln.Addr().String()
}

func serveSSH(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		for r := range chReqs {
			if r.Type == "exec" {
				_ = r.Reply(true, nil)
				fmt.Fprintf(ch, "hello %s", sc.User())
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				ch.Close()
				break
			}
			_ = r.Reply(false, nil)
		}
	}
}

func sshRun(c certs.SSHCert, key ssh.Signer) (string, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.Certificate))
	if err != nil {
		return "", err
	}
	certSigner, err := ssh.NewCertSigner(pk.(*ssh.Certificate), key)
	if err != nil {
		return "", err
	}
	client, err := ssh.Dial("tcp", c.Address, &ssh.ClientConfig{
		User:            c.Login,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // test target only
		Timeout:         5 * time.Second,
	})
	if err != nil {
		return "", err
	}
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	out, err := s.Output("whoami")
	return string(out), err
}

func newKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, string(ssh.MarshalAuthorizedKey(s.PublicKey()))
}

func isStatus(err error, code int) bool {
	var apiErr *cli.APIError
	return errors.As(err, &apiErr) && apiErr.Status == code
}
