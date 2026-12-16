package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// SSHRunner runs the ssh client with the given arguments.
type SSHRunner interface {
	Run(ctx context.Context, args []string) error
}

// ExecSSH runs the system `ssh` binary attached to the terminal.
type ExecSSH struct{}

// Run implements SSHRunner.
func (ExecSSH) Run(ctx context.Context, args []string) error {
	cmd := exec.CommandContext(ctx, "ssh", args...) //nolint:gosec // G204: fixed binary; args are our flags plus the user's own command
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// sshCmd connects to a resource using an active grant. It creates a fresh
// key pair per grant, gets it signed, and runs ssh with that key only.
type sshCmd struct{}

func (sshCmd) Name() string { return "ssh" }
func (sshCmd) Summary() string {
	return "connect with an active grant: ssh RESOURCE [-- remote command]"
}
func (sshCmd) Run(ctx context.Context, env *Env, args []string) error {
	resource, rest, err := firstArg(args, "resource")
	if err != nil {
		return err
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	api, err := env.api()
	if err != nil {
		return err
	}
	grants, err := api.Grants(ctx)
	if err != nil {
		return err
	}
	grantID := ""
	for _, g := range grants {
		if g.ResourceID == resource {
			grantID = g.ID
			break
		}
	}
	if grantID == "" {
		return fmt.Errorf("no active grant for %s: run `dwarpal request %s --role ROLE --for 1h --reason ...` first", resource, resource)
	}

	keyPath, pub, err := ensureKey(env.KeyDir, grantID)
	if err != nil {
		return err
	}
	cert, err := api.IssueSSH(ctx, grantID, pub)
	if err != nil {
		return err
	}
	certPath := keyPath + "-cert.pub"
	if err := os.WriteFile(certPath, []byte(cert.Certificate), 0o600); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cert.Address)
	if err != nil {
		return fmt.Errorf("resource address %q: %w", cert.Address, err)
	}
	sshArgs := []string{
		"-i", keyPath,
		"-o", "CertificateFile=" + certPath,
		"-o", "IdentitiesOnly=yes",
		"-p", port,
		"-l", cert.Login,
	}
	// ssh stops parsing options at the host, so anything after it is the
	// remote command.
	sshArgs = append(sshArgs, host)
	sshArgs = append(sshArgs, rest...)
	return env.SSH.Run(ctx, sshArgs)
}

// ensureKey returns the private key path and public key line for a grant,
// creating an Ed25519 key pair if none exists yet.
func ensureKey(dir, grantID string) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	keyPath := filepath.Join(dir, grantID)
	if b, err := os.ReadFile(keyPath); err == nil {
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return "", "", fmt.Errorf("%s: %w", keyPath, err)
		}
		return keyPath, string(ssh.MarshalAuthorizedKey(signer.PublicKey())), nil
	}
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "dwarpal "+grantID)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", err
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return "", "", err
	}
	return keyPath, string(ssh.MarshalAuthorizedKey(sshPub)), nil
}
