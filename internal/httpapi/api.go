// Package httpapi serves the /api/v1 REST API. Handlers only parse input,
// call one service method and write the response; all rules live in the
// services behind the small interfaces below.
package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
	"github.com/dwarpal-hq/dwarpal/internal/grants"
)

// Authenticator resolves the caller of a request.
type Authenticator interface {
	Authenticate(r *http.Request) (domain.Principal, error)
}

// ResourceLister lists requestable resources.
type ResourceLister interface {
	List(ctx context.Context) ([]domain.Resource, error)
}

// Requester creates access requests.
type Requester interface {
	Request(ctx context.Context, p domain.Principal, in grants.NewRequest) (domain.AccessRequest, *domain.Grant, error)
	PendingRequests(ctx context.Context, p domain.Principal) ([]domain.AccessRequest, error)
}

// Decider approves or denies requests.
type Decider interface {
	Approve(ctx context.Context, p domain.Principal, id, comment string) (domain.AccessRequest, *domain.Grant, error)
	Deny(ctx context.Context, p domain.Principal, id, comment string) (domain.AccessRequest, error)
}

// GrantManager lists and revokes grants.
type GrantManager interface {
	ActiveGrants(ctx context.Context, p domain.Principal) ([]domain.Grant, error)
	Revoke(ctx context.Context, p domain.Principal, id string) (domain.Grant, error)
}

// SSHCertIssuer issues SSH certificates for grants.
type SSHCertIssuer interface {
	IssueSSH(ctx context.Context, p domain.Principal, grantID, publicKey string) (certs.SSHCert, error)
}

// CAKeys exposes CA public keys for target configuration.
type CAKeys interface {
	PublicKey() string
}

// Deps are the API's collaborators.
type Deps struct {
	Auth      Authenticator
	Resources ResourceLister
	Requests  Requester
	Decisions Decider
	Grants    GrantManager
	Certs     SSHCertIssuer
	SSHCA     CAKeys
	Log       *slog.Logger
}

// maxBody caps request bodies; no API input is anywhere near this.
const maxBody = 64 << 10

// NewHandler returns the API handler with all routes registered.
func NewHandler(d Deps) http.Handler {
	a := &api{d: d}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/ca/ssh", a.sshCAKey) // public: targets fetch it at setup
	mux.Handle("GET /api/v1/me", a.authed(a.me))
	mux.Handle("GET /api/v1/resources", a.authed(a.listResources))
	mux.Handle("POST /api/v1/requests", a.authed(a.createRequest))
	mux.Handle("GET /api/v1/requests", a.authed(a.listPending))
	mux.Handle("POST /api/v1/requests/{id}/approve", a.authed(a.approve))
	mux.Handle("POST /api/v1/requests/{id}/deny", a.authed(a.deny))
	mux.Handle("GET /api/v1/grants", a.authed(a.listGrants))
	mux.Handle("POST /api/v1/grants/{id}/revoke", a.authed(a.revoke))
	mux.Handle("POST /api/v1/grants/{id}/certs/ssh", a.authed(a.issueSSH))
	return mux
}

type api struct{ d Deps }

type authedFunc func(w http.ResponseWriter, r *http.Request, p domain.Principal)

func (a *api) authed(fn authedFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := a.d.Auth.Authenticate(r)
		if err != nil {
			a.fail(w, r, domain.ErrUnauthenticated)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		fn(w, r, p)
	})
}

func (a *api) sshCAKey(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(a.d.SSHCA.PublicKey()))
}

func (a *api) me(w http.ResponseWriter, _ *http.Request, p domain.Principal) {
	writeJSON(w, http.StatusOK, map[string]any{"id": p.UserID, "email": p.Email, "roles": p.Roles})
}

func (a *api) listResources(w http.ResponseWriter, r *http.Request, _ domain.Principal) {
	res, err := a.d.Resources.List(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resources": res})
}

type createRequestBody struct {
	ResourceID string `json:"resource_id"`
	Role       string `json:"role"`
	Duration   string `json:"duration"` // Go duration, e.g. "2h"
	Reason     string `json:"reason"`
}

func (a *api) createRequest(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	var body createRequestBody
	if !a.decode(w, r, &body) {
		return
	}
	d, err := time.ParseDuration(body.Duration)
	if err != nil {
		a.fail(w, r, errors.Join(domain.ErrInvalidArgument, err))
		return
	}
	req, g, err := a.d.Requests.Request(r.Context(), p, grants.NewRequest{ResourceID: body.ResourceID, Role: body.Role, Duration: d, Reason: body.Reason})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"request": req, "grant": g})
}

func (a *api) listPending(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	reqs, err := a.d.Requests.PendingRequests(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs})
}

type decisionBody struct {
	Comment string `json:"comment"`
}

func (a *api) approve(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	var body decisionBody
	if !a.decodeOptional(w, r, &body) {
		return
	}
	req, g, err := a.d.Decisions.Approve(r.Context(), p, r.PathValue("id"), body.Comment)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": req, "grant": g})
}

func (a *api) deny(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	var body decisionBody
	if !a.decodeOptional(w, r, &body) {
		return
	}
	req, err := a.d.Decisions.Deny(r.Context(), p, r.PathValue("id"), body.Comment)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (a *api) listGrants(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	gs, err := a.d.Grants.ActiveGrants(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": gs})
}

func (a *api) revoke(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	g, err := a.d.Grants.Revoke(r.Context(), p, r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grant": g})
}

type sshCertBody struct {
	PublicKey string `json:"public_key"`
}

func (a *api) issueSSH(w http.ResponseWriter, r *http.Request, p domain.Principal) {
	var body sshCertBody
	if !a.decode(w, r, &body) {
		return
	}
	c, err := a.d.Certs.IssueSSH(r.Context(), p, r.PathValue("id"), body.PublicKey)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}
