// Package policy decides whether an access request may be made and how many
// approvals it needs. Milestone 1 uses simple label-matching rules loaded
// from YAML; a Cedar-backed engine can replace it later behind the same
// grants.PolicyDecider interface.
package policy

import (
	"fmt"
	"io"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/dwarpal-hq/dwarpal/internal/domain"
)

// Rule grants requesters with any of RequesterRoles the right to ask for
// one of Roles on resources whose labels include every Match pair.
type Rule struct {
	Name           string            `yaml:"name"`
	Match          map[string]string `yaml:"match"`
	RequesterRoles []string          `yaml:"requester_roles"`
	Roles          []string          `yaml:"roles"`
	MaxDuration    time.Duration     `yaml:"max_duration"`
	Approvals      int               `yaml:"approvals"`
	RequireReason  bool              `yaml:"require_reason"`
}

// Rules is an ordered rule set. The first matching rule wins.
type Rules struct {
	rules []Rule
}

// NewRules validates and returns a rule set.
func NewRules(rules []Rule) (*Rules, error) {
	for i, r := range rules {
		if r.Name == "" {
			return nil, fmt.Errorf("rule %d: name is required", i)
		}
		if r.MaxDuration <= 0 {
			return nil, fmt.Errorf("rule %q: max_duration must be positive", r.Name)
		}
		if r.Approvals < 0 {
			return nil, fmt.Errorf("rule %q: approvals must not be negative", r.Name)
		}
		if len(r.Roles) == 0 || len(r.RequesterRoles) == 0 {
			return nil, fmt.Errorf("rule %q: roles and requester_roles are required", r.Name)
		}
	}
	return &Rules{rules: append([]Rule(nil), rules...)}, nil
}

// LoadYAML reads a rule set of the form `rules: [...]`.
func LoadYAML(r io.Reader) (*Rules, error) {
	var doc struct {
		Rules []Rule `yaml:"rules"`
	}
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return NewRules(doc.Rules)
}

// Decide evaluates the request. It never returns an error for a denial;
// denial is a Decision with Allowed false.
func (rs *Rules) Decide(p domain.Principal, res domain.Resource, role string, d time.Duration) domain.PolicyDecision {
	for _, r := range rs.rules {
		if !labelsMatch(r.Match, res.Labels) || !contains(r.Roles, role) || !anyRole(p, r.RequesterRoles) {
			continue
		}
		if d > r.MaxDuration {
			return domain.PolicyDecision{Rule: r.Name, Why: fmt.Sprintf("duration %s exceeds maximum %s", d, r.MaxDuration)}
		}
		return domain.PolicyDecision{
			Allowed:           true,
			RequiredApprovals: r.Approvals,
			MaxDuration:       r.MaxDuration,
			RequireReason:     r.RequireReason,
			Rule:              r.Name,
		}
	}
	return domain.PolicyDecision{Why: "no policy allows this request"}
}

func labelsMatch(want, have map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func anyRole(p domain.Principal, roles []string) bool {
	for _, r := range roles {
		if p.HasRole(r) {
			return true
		}
	}
	return false
}
