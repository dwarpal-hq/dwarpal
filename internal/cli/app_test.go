package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

type fakeAPI struct {
	API      // unimplemented methods panic if a test calls them
	grants   []domain.Grant
	issued   string
	requests []string
}

func (f *fakeAPI) Grants(context.Context) ([]domain.Grant, error) { return f.grants, nil }
func (f *fakeAPI) IssueSSH(_ context.Context, id, pub string) (certs.SSHCert, error) {
	f.issued = id
	return certs.SSHCert{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", Login: "ubuntu", Address: "10.0.0.1:2222"}, nil
}
func (f *fakeAPI) Request(_ context.Context, res, role string, d time.Duration, reason string) (RequestResult, error) {
	f.requests = append(f.requests, res+"/"+role+"/"+d.String()+"/"+reason)
	return RequestResult{Request: domain.AccessRequest{ID: "req_1", RequiredApprovals: 1}}, nil
}

type memConfig struct{ c *Config }

func (m memConfig) Load() (Config, error) {
	if m.c == nil {
		return Config{}, ErrNotLoggedIn
	}
	return *m.c, nil
}
func (m memConfig) Save(c Config) error { *m.c = c; return nil }

type recordSSH struct{ args []string }

func (r *recordSSH) Run(_ context.Context, args []string) error { r.args = args; return nil }

func newTestApp(t *testing.T, api *fakeAPI) (*App, *bytes.Buffer, *recordSSH, string) {
	out, runner, dir := &bytes.Buffer{}, &recordSSH{}, t.TempDir()
	env := &Env{
		Out: out, Config: memConfig{&Config{Server: "https://x", Token: "t"}},
		NewAPI: func(Config) API { return api }, KeyDir: dir, SSH: runner, Now: time.Now,
	}
	return NewApp(env, DefaultCommands()...), out, runner, dir
}

func TestSSHUsesGrantCertAndOnlyThatKey(t *testing.T) {
	api := &fakeAPI{grants: []domain.Grant{{ID: "grt_1", ResourceID: "prod-api-1"}}}
	app, _, runner, dir := newTestApp(t, api)
	if err := app.Run(context.Background(), []string{"ssh", "prod-api-1", "--", "uptime"}); err != nil {
		t.Fatal(err)
	}
	if api.issued != "grt_1" {
		t.Fatalf("issued for %q", api.issued)
	}
	got := strings.Join(runner.args, " ")
	key := filepath.Join(dir, "grt_1")
	want := "-i " + key + " -o CertificateFile=" + key + "-cert.pub -o IdentitiesOnly=yes -p 2222 -l ubuntu 10.0.0.1 uptime"
	if got != want {
		t.Fatalf("ssh args:\n got %s\nwant %s", got, want)
	}
}

func TestSSHWithoutGrantExplainsNextStep(t *testing.T) {
	app, _, _, _ := newTestApp(t, &fakeAPI{})
	err := app.Run(context.Background(), []string{"ssh", "prod-api-1"})
	if err == nil || !strings.Contains(err.Error(), "dwarpal request prod-api-1") {
		t.Fatalf("got %v", err)
	}
}

func TestRequestParsesFlags(t *testing.T) {
	api := &fakeAPI{}
	app, out, _, _ := newTestApp(t, api)
	err := app.Run(context.Background(), []string{"request", "prod-api-1", "--role", "deploy", "--for", "2h", "--reason", "INC-482"})
	if err != nil {
		t.Fatal(err)
	}
	if api.requests[0] != "prod-api-1/deploy/2h0m0s/INC-482" {
		t.Fatalf("got %v", api.requests)
	}
	if !strings.Contains(out.String(), "waiting for 1 approval") {
		t.Fatalf("output %q", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	app, _, _, _ := newTestApp(t, &fakeAPI{})
	if err := app.Run(context.Background(), []string{"nope"}); err == nil {
		t.Fatal("want error")
	}
}
