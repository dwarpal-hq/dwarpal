package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

func newFlags(name string, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("dwarpal "+name, flag.ContinueOnError)
	fs.SetOutput(out)
	return fs
}

// loginCmd saves the server URL and token.
type loginCmd struct{}

func (loginCmd) Name() string    { return "login" }
func (loginCmd) Summary() string { return "save the server URL and your token" }
func (loginCmd) Run(ctx context.Context, env *Env, args []string) error {
	fs := newFlags("login", env.Out)
	server := fs.String("server", "", "server URL, e.g. https://dwarpal.example.com")
	token := fs.String("token", "", "API token from your admin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *token == "" {
		return errors.New("--server and --token are required")
	}
	cfg := Config{Server: *server, Token: *token}
	me, err := env.NewAPI(cfg).Me(ctx)
	if err != nil {
		return err
	}
	if err := env.Config.Save(cfg); err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "Logged in as %v (roles: %v)\n", me["email"], me["roles"])
	return nil
}

// lsCmd lists resources.
type lsCmd struct{}

func (lsCmd) Name() string    { return "ls" }
func (lsCmd) Summary() string { return "list resources you can request" }
func (lsCmd) Run(ctx context.Context, env *Env, _ []string) error {
	api, err := env.api()
	if err != nil {
		return err
	}
	res, err := api.Resources(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tLABELS\tROLES")
	for _, r := range res {
		roles := make([]string, 0, len(r.Logins))
		for role := range r.Logins {
			roles = append(roles, role)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Kind, formatLabels(r.Labels), strings.Join(sorted(roles), ","))
	}
	return tw.Flush()
}

// requestCmd asks for access.
type requestCmd struct{}

func (requestCmd) Name() string { return "request" }
func (requestCmd) Summary() string {
	return "request access: request RESOURCE --role R --for 2h --reason TEXT"
}
func (requestCmd) Run(ctx context.Context, env *Env, args []string) error {
	resource, rest, err := firstArg(args, "resource")
	if err != nil {
		return err
	}
	fs := newFlags("request", env.Out)
	role := fs.String("role", "", "role to request, e.g. deploy")
	dur := fs.Duration("for", time.Hour, "how long you need access")
	reason := fs.String("reason", "", "why you need access, e.g. a ticket id")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	api, err := env.api()
	if err != nil {
		return err
	}
	out, err := api.Request(ctx, resource, *role, *dur, *reason)
	if err != nil {
		return err
	}
	if out.Grant != nil {
		fmt.Fprintf(env.Out, "Approved by policy. Grant %s is active until %s.\n", out.Grant.ID, out.Grant.EndsAt.Local().Format(time.Kitchen))
		return nil
	}
	fmt.Fprintf(env.Out, "Request %s is waiting for %d approval(s).\n", out.Request.ID, out.Request.RequiredApprovals)
	return nil
}

// pendingCmd lists requests waiting for a decision.
type pendingCmd struct{}

func (pendingCmd) Name() string    { return "pending" }
func (pendingCmd) Summary() string { return "list requests waiting for approval (approvers)" }
func (pendingCmd) Run(ctx context.Context, env *Env, _ []string) error {
	api, err := env.api()
	if err != nil {
		return err
	}
	reqs, err := api.Pending(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSER\tRESOURCE\tROLE\tFOR\tREASON")
	for _, r := range reqs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.UserID, r.ResourceID, r.Role, r.Duration, r.Reason)
	}
	return tw.Flush()
}

// decideCmd approves or denies a request.
type decideCmd struct{ approve bool }

func (d decideCmd) Name() string {
	if d.approve {
		return "approve"
	}
	return "deny"
}
func (d decideCmd) Summary() string {
	return d.Name() + " a request: " + d.Name() + " REQUEST_ID [--comment TEXT]"
}
func (d decideCmd) Run(ctx context.Context, env *Env, args []string) error {
	id, rest, err := firstArg(args, "request id")
	if err != nil {
		return err
	}
	fs := newFlags(d.Name(), env.Out)
	comment := fs.String("comment", "", "optional comment")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	api, err := env.api()
	if err != nil {
		return err
	}
	out, err := api.Decide(ctx, id, d.approve, *comment)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "Request %s is %s.\n", out.Request.ID, out.Request.Status)
	return nil
}

// statusCmd shows active grants.
type statusCmd struct{}

func (statusCmd) Name() string    { return "status" }
func (statusCmd) Summary() string { return "show your active grants" }
func (statusCmd) Run(ctx context.Context, env *Env, _ []string) error {
	api, err := env.api()
	if err != nil {
		return err
	}
	gs, err := api.Grants(ctx)
	if err != nil {
		return err
	}
	if len(gs) == 0 {
		fmt.Fprintln(env.Out, "No active grants.")
		return nil
	}
	now := env.Now()
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "GRANT\tRESOURCE\tROLE\tEXPIRES IN")
	for _, g := range gs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", g.ID, g.ResourceID, g.Role, g.EndsAt.Sub(now).Round(time.Minute))
	}
	return tw.Flush()
}

// revokeCmd ends a grant early.
type revokeCmd struct{}

func (revokeCmd) Name() string    { return "revoke" }
func (revokeCmd) Summary() string { return "end a grant early: revoke GRANT_ID" }
func (revokeCmd) Run(ctx context.Context, env *Env, args []string) error {
	id, _, err := firstArg(args, "grant id")
	if err != nil {
		return err
	}
	api, err := env.api()
	if err != nil {
		return err
	}
	if err := api.Revoke(ctx, id); err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "Grant %s revoked.\n", id)
	return nil
}

func firstArg(args []string, what string) (string, []string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, fmt.Errorf("missing %s", what)
	}
	return args[0], args[1:], nil
}

func formatLabels(l map[string]string) string {
	parts := make([]string, 0, len(l))
	for k, v := range l {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(sorted(parts), ",")
}

func sorted(s []string) []string {
	sort.Strings(s)
	return s
}
