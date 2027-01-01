# Architecture and design rules

## Components

| Binary | Role | Status |
|---|---|---|
| `dwarpal-server` | Control plane: REST API, policy, grants, CA, audit | Milestone 1 |
| `dwarpal` | Engineer CLI | Milestone 1 |
| `dwarpal-gateway` | SSH (then Kubernetes, Postgres) proxy with session recording | Later |
| `dwarpal-agent` | Runs next to targets, dials out to the gateway over mTLS | Later |

## Request flow

```
pending ──approve (enough approvals)──▶ approved ──▶ grant created
   │                                        │
   └──deny──▶ denied                         └──revoke──▶ revoked
grant: active while StartsAt <= now < EndsAt and not revoked
```

- Policy decides, per request, whether it is allowed, the maximum duration,
  whether a reason is required and how many approvals it needs (0 = auto).
- Self-approval is always blocked. An approver can decide once per request.
- SSH certificates are valid from now-2m (clock skew) for at most 10 minutes
  and never past the grant's end. The CLI fetches a fresh one for every
  connection, so a revoked grant cannot open new sessions for long. They carry only the Unix login mapped from the grant's role, and permit a PTY
  but no port, agent or X11 forwarding.
- Every state change and every issued certificate is an audit event. Each
  event's SHA-256 hash covers its content and the previous event's hash, so
  `audit.Verify` catches any edit, deletion or reordering. The Postgres schema
  also blocks UPDATE and DELETE on `audit_events` with a trigger.

## SOLID, applied

| Principle | Where you see it |
|---|---|
| Single responsibility | `grants` owns the lifecycle; `certs` only issues credentials for a grant; `ca` only signs; HTTP handlers only parse, call one method and respond. |
| Open/closed | New CLI commands are new `cli.Command` types; new stores implement the repository interfaces; a Cedar engine can replace `policy.Rules` behind `grants.PolicyDecider`. |
| Liskov substitution | Every store runs `grantstest.Run`, the shared repository contract suite. |
| Interface segregation | Consumers declare 1-4 method interfaces they need (`ResourceFinder`, `SSHIssuer`, `Decider`, ...), not one big service. |
| Dependency inversion | `grants`, `certs` and `httpapi` depend only on interfaces and `domain`; `cmd/dwarpal-server/main.go` is the only file that names concrete adapters. No package-level mutable state (enforced by `gochecknoglobals`). |

## Atomic updates

Repositories expose `Update(ctx, id, fn)`. The adapter runs `fn` under a lock
(memory) or inside a transaction with `SELECT ... FOR UPDATE` (Postgres), so
two approvers clicking at once cannot both create a grant.
