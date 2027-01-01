<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dwarpal-wordmark-white.png">
    <img src="docs/assets/dwarpal-wordmark.png" alt="Dwarpal" width="380">
  </picture>
</p>

# Dwarpal

Just-in-time, time-boxed access to production for small and mid-size teams.
Nobody keeps a standing SSH key: an engineer asks for 2 hours on
`prod-api-1`, a teammate approves, Dwarpal issues a certificate that dies when
the window ends, and every step lands in a tamper-evident audit log.

## What Dwarpal does

Dwarpal is privileged access management (PAM) for small and mid-size
companies. It replaces shared, permanent admin access with short, approved,
recorded access:

- **Just-in-time access.** Engineers ask for access to a server for a set
  time (for example 2 hours) and give a reason.
- **Approvals.** Policy decides what is auto-approved (staging) and what
  needs one or two teammates to approve (production). Nobody approves their
  own request.
- **No standing keys.** Dwarpal's certificate authority issues short-lived
  SSH certificates tied to the grant. When the grant ends, access ends.
- **Audit trail.** Every request, approval, certificate and revoke is logged
  in a tamper-evident, hash-chained audit log for auditors.
- **Coming next:** SSO login, session recording and replay, Slack approvals,
  Kubernetes and Postgres access, and CSV/PDF audit reports.

Who it's for: an IT or DevOps head at a 20 to 500 person company who needs
to prove to auditors who accessed production, without buying enterprise PAM.

Competitors and their prices: [docs/competitors.md](docs/competitors.md).

> **Status: milestone 1 (pre-alpha).** The control plane, SSH certificate
> authority, request/approve/revoke flow, hash-chained audit log and the
> `dwarpal` CLI work end to end. Storage is in memory, login is by static
> token, and the CLI connects straight to servers. Postgres, SSO, the gateway,
> agent, session recording and Slack come next (see [docs/roadmap.md](docs/roadmap.md)).
> Do not use it for real production access yet.

## How it works today

```
engineer ──dwarpal request──▶ dwarpal-server ◀──dwarpal approve── approver
    │                           │  policy · grants · SSH user CA · audit
    │◀──── short-lived cert ────┘
    └──ssh (cert, TTL = grant)──▶ server with TrustedUserCAKeys = Dwarpal CA
```

## Try it

```sh
make build                                   # bin/dwarpal, bin/dwarpal-server, ...
for f in policy inventory users; do cp config/$f.example.yaml config/$f.yaml; done
# edit config/users.yaml: set real tokens (openssl rand -hex 24)
# edit config/inventory.yaml: point at a server you control
./bin/dwarpal-server

# On each target server, trust the Dwarpal CA once:
curl -s http://DWARPAL:8080/api/v1/ca/ssh | sudo tee /etc/ssh/dwarpal_user_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/dwarpal_user_ca.pub' | sudo tee /etc/ssh/sshd_config.d/dwarpal.conf
sudo systemctl reload ssh

# Engineer
dwarpal login --server http://DWARPAL:8080 --token ALICE_TOKEN
dwarpal request prod-api-1 --role deploy --for 2h --reason "INC-482 hotfix"
# Approver (another terminal / user)
dwarpal pending
dwarpal approve req_...
# Engineer
dwarpal ssh prod-api-1
dwarpal status
```

A full AWS walkthrough is in [docs/quickstart-aws.md](docs/quickstart-aws.md).

## Layout

| Path | What it is |
|---|---|
| `cmd/dwarpal-server` | Control plane: REST API, policy, CA, audit. The only place adapters are wired. |
| `cmd/dwarpal` | Engineer CLI |
| `cmd/dwarpal-gateway`, `cmd/dwarpal-agent` | Placeholders for later milestones |
| `internal/domain` | Core types and errors, no dependencies |
| `internal/grants` | Request and grant lifecycle (state machine) + repository contract tests |
| `internal/policy` | Label-matching rules from YAML |
| `internal/ca` | SSH user CA |
| `internal/certs` | Issues certificates for an active grant |
| `internal/audit` | Hash-chained, append-only audit writer |
| `internal/auth` | Static-token authenticator (SSO later) |
| `internal/httpapi` | `/api/v1` handlers |
| `internal/store` | In-memory store and the Postgres schema |
| `e2e` | In-process test of the whole SSH loop |
| `ee/` | Paid features, commercial licence (empty) |

Design rules are in [docs/architecture.md](docs/architecture.md). All code
follows SOLID: small interfaces declared where they are used, one job per
package, concrete types wired only in `cmd/*/main.go`.

## Development

```sh
make test     # unit + e2e tests
make race     # with the race detector
make lint     # golangci-lint
make vuln     # govulncheck
```

Requires Go 1.26 or newer.

## Owner

Dwarpal is built by [CloudCortex](https://cloudcortex.in) and maintained by
**Satyam** ([@satyam88](https://github.com/satyam88)).

## Licence

Apache-2.0 for everything outside `ee/`. See [LICENSE](LICENSE) and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities.
