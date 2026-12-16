// Package cli implements the `dwarpal` engineer CLI: a thin API client plus
// one small type per subcommand.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/certs"
	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// Client calls the Dwarpal REST API.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// NewClient returns a client for the server at base (e.g. https://dwarpal.example.com).
func NewClient(base, token string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: hc}
}

// APIError is a non-2xx response.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("server: %s (HTTP %d)", e.Message, e.Status) }

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Me returns the caller's identity.
func (c *Client) Me(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.do(ctx, http.MethodGet, "/api/v1/me", nil, &out)
}

// Resources lists requestable resources.
func (c *Client) Resources(ctx context.Context) ([]domain.Resource, error) {
	var out struct {
		Resources []domain.Resource `json:"resources"`
	}
	return out.Resources, c.do(ctx, http.MethodGet, "/api/v1/resources", nil, &out)
}

// RequestResult is returned by Request and Approve.
type RequestResult struct {
	Request domain.AccessRequest `json:"request"`
	Grant   *domain.Grant        `json:"grant"`
}

// Request creates an access request.
func (c *Client) Request(ctx context.Context, resource, role string, d time.Duration, reason string) (RequestResult, error) {
	var out RequestResult
	in := map[string]string{"resource_id": resource, "role": role, "duration": d.String(), "reason": reason}
	return out, c.do(ctx, http.MethodPost, "/api/v1/requests", in, &out)
}

// Pending lists requests waiting for a decision.
func (c *Client) Pending(ctx context.Context) ([]domain.AccessRequest, error) {
	var out struct {
		Requests []domain.AccessRequest `json:"requests"`
	}
	return out.Requests, c.do(ctx, http.MethodGet, "/api/v1/requests", nil, &out)
}

// Decide approves (approve=true) or denies a request.
func (c *Client) Decide(ctx context.Context, id string, approve bool, comment string) (RequestResult, error) {
	verb := "deny"
	if approve {
		verb = "approve"
	}
	var out RequestResult
	return out, c.do(ctx, http.MethodPost, "/api/v1/requests/"+id+"/"+verb, map[string]string{"comment": comment}, &out)
}

// Grants lists the caller's active grants.
func (c *Client) Grants(ctx context.Context) ([]domain.Grant, error) {
	var out struct {
		Grants []domain.Grant `json:"grants"`
	}
	return out.Grants, c.do(ctx, http.MethodGet, "/api/v1/grants", nil, &out)
}

// Revoke ends a grant early.
func (c *Client) Revoke(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/grants/"+id+"/revoke", nil, nil)
}

// IssueSSH asks for an SSH certificate for publicKey.
func (c *Client) IssueSSH(ctx context.Context, grantID, publicKey string) (certs.SSHCert, error) {
	var out certs.SSHCert
	return out, c.do(ctx, http.MethodPost, "/api/v1/grants/"+grantID+"/certs/ssh", map[string]string{"public_key": publicKey}, &out)
}
