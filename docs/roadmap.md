# Roadmap

Follows the 16-week MVP plan. Each milestone is one reviewable PR or a few.

| Milestone | Scope | Status |
|---|---|---|
| 1 | Repo, CI, schema; grants state machine; label policy; SSH user CA; hash-chained audit; REST API; CLI (`login ls request pending approve deny status revoke ssh`); static-token auth | This PR |
| 2 | Postgres store (passes `grantstest`), audit log in Postgres, goose migrations on start, grant expiry sweeper | Next |
| 3 | OIDC login (Google, Entra ID) with CLI device-code flow; group-to-role mapping; drop static tokens outside dev mode | |
| 4 | `dwarpal-agent` (outbound mTLS tunnel, one-time enrollment token) and `dwarpal-gateway` SSH proxy; revoke closes sessions within 10 s | |
| 5 | Session recording (asciicast v2 to S3/MinIO), replay API | |
| 6 | Slack approvals (request card with Approve/Deny) | |
| 7 | Kubernetes proxy with impersonation and exec recording; `dwarpal kube` | |
| 8 | Audit search, CSV/PDF export, web UI, Helm chart | |
| v0.2 | Postgres proxy | |

## Known gaps in milestone 1

- In-memory storage: a restart loses requests, grants and audit events.
- The CA key is stored unencrypted on disk (mode 0600). Master-key
  encryption and KMS come with the Postgres store.
- Revoking a grant stops new certificates, but an already issued certificate
  works for up to 10 more minutes and open sessions continue until the
  gateway exists.
- Static bearer tokens; no MFA. Use only for trials on a restricted network.
