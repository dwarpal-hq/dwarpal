package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// API is the server surface the commands use. *Client implements it;
// tests use a fake.
type API interface {
	Me(ctx context.Context) (map[string]any, error)
	Resources(ctx context.Context) ([]domain.Resource, error)
	Request(ctx context.Context, resource, role string, d time.Duration, reason string) (RequestResult, error)
	Pending(ctx context.Context) ([]domain.AccessRequest, error)
	Decide(ctx context.Context, id string, approve bool, comment string) (RequestResult, error)
	Grants(ctx context.Context) ([]domain.Grant, error)
	Revoke(ctx context.Context, id string) error
	IssueSSH(ctx context.Context, grantID, publicKey string) (certs.SSHCert, error)
}

// Env is what every command may use.
type Env struct {
	Out    io.Writer
	Config ConfigStore
	NewAPI func(Config) API
	KeyDir string    // where short-lived SSH keys and certs are written
	SSH    SSHRunner // runs the ssh binary
	Now    func() time.Time
}

// api loads the saved login and returns a client.
func (e *Env) api() (API, error) {
	c, err := e.Config.Load()
	if err != nil {
		return nil, err
	}
	return e.NewAPI(c), nil
}

// Command is one `dwarpal <name>` subcommand. New commands are added by
// registering a new type; the dispatcher does not change.
type Command interface {
	Name() string
	Summary() string
	Run(ctx context.Context, env *Env, args []string) error
}

// App dispatches to registered commands.
type App struct {
	env  *Env
	cmds map[string]Command
}

// NewApp returns an App with the given commands.
func NewApp(env *Env, cmds ...Command) *App {
	m := make(map[string]Command, len(cmds))
	for _, c := range cmds {
		m[c.Name()] = c
	}
	return &App{env: env, cmds: m}
}

// DefaultCommands is the standard command set.
func DefaultCommands() []Command {
	return []Command{
		loginCmd{}, lsCmd{}, requestCmd{}, pendingCmd{}, decideCmd{approve: true}, decideCmd{approve: false},
		statusCmd{}, revokeCmd{}, sshCmd{},
	}
}

// Run executes args[0] with the remaining args.
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		a.usage()
		return nil
	}
	c, ok := a.cmds[args[0]]
	if !ok {
		a.usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
	return c.Run(ctx, a.env, args[1:])
}

func (a *App) usage() {
	names := make([]string, 0, len(a.cmds))
	for n := range a.cmds {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintln(a.env.Out, "Usage: dwarpal <command> [flags]\n\nCommands:")
	tw := tabwriter.NewWriter(a.env.Out, 0, 4, 2, ' ', 0)
	for _, n := range names {
		fmt.Fprintf(tw, "  %s\t%s\n", n, a.cmds[n].Summary())
	}
	_ = tw.Flush()
}
