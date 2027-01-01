// Package inventory lists the resources users can request. Milestone 1
// reads a static YAML file; agent enrollment will feed the same
// interfaces from Postgres later.
package inventory

import (
	"context"
	"fmt"
	"io"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// Static is a read-only, in-memory inventory.
type Static struct {
	byID map[string]domain.Resource
}

// NewStatic validates resources and returns an inventory.
func NewStatic(resources []domain.Resource) (*Static, error) {
	byID := make(map[string]domain.Resource, len(resources))
	for i, r := range resources {
		if r.ID == "" || r.Kind == "" {
			return nil, fmt.Errorf("resource %d: id and kind are required", i)
		}
		if _, dup := byID[r.ID]; dup {
			return nil, fmt.Errorf("resource %q: duplicate id", r.ID)
		}
		if r.Kind == domain.KindSSH && (r.Address == "" || len(r.Logins) == 0) {
			return nil, fmt.Errorf("resource %q: ssh resources need address and logins", r.ID)
		}
		if r.Name == "" {
			r.Name = r.ID
		}
		byID[r.ID] = r
	}
	return &Static{byID: byID}, nil
}

// LoadYAML reads `resources: [...]`.
func LoadYAML(r io.Reader) (*Static, error) {
	var doc struct {
		Resources []struct {
			ID      string            `yaml:"id"`
			Kind    string            `yaml:"kind"`
			Name    string            `yaml:"name"`
			Address string            `yaml:"address"`
			Labels  map[string]string `yaml:"labels"`
			Logins  map[string]string `yaml:"logins"`
		} `yaml:"resources"`
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse inventory: %w", err)
	}
	res := make([]domain.Resource, 0, len(doc.Resources))
	for _, d := range doc.Resources {
		res = append(res, domain.Resource{
			ID: d.ID, Kind: domain.ResourceKind(d.Kind), Name: d.Name,
			Address: d.Address, Labels: d.Labels, Logins: d.Logins,
		})
	}
	return NewStatic(res)
}

// Resource returns a resource by id.
func (s *Static) Resource(_ context.Context, id string) (domain.Resource, error) {
	r, ok := s.byID[id]
	if !ok {
		return domain.Resource{}, fmt.Errorf("%w: resource %s", domain.ErrNotFound, id)
	}
	return r, nil
}

// List returns all resources sorted by id.
func (s *Static) List(_ context.Context) ([]domain.Resource, error) {
	out := make([]domain.Resource, 0, len(s.byID))
	for _, r := range s.byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
