package authzero

import (
	"cmp"
	"context"
	"errors"
	"net/http"
)

const scopeEvaluate = "authzero:evaluate"

type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Question struct {
	Subject  Entity         `json:"subject"`
	Action   Action         `json:"action"`
	Resource Entity         `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

type Decision struct {
	Allowed bool
	Context map[string]any
}

type Decisions struct {
	service *Service
	base    string
}

func NewDecisions(cfg ServiceConfig) (*Decisions, error) {
	cfg.Resource = cmp.Or(cfg.Resource, cfg.Issuer+"/access")
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{scopeEvaluate}
	}
	s, err := NewService(cfg)
	if err != nil {
		return nil, err
	}
	return &Decisions{service: s, base: cfg.Issuer + "/access/v1"}, nil
}

type decision struct {
	Decision *bool          `json:"decision"`
	Context  map[string]any `json:"context"`
}

var errNoDecision = errors.New("authzero: the answer holds no decision")

func (d *Decisions) Evaluate(ctx context.Context, q Question) (Decision, error) {
	var out decision
	if err := d.service.call(ctx, http.MethodPost, d.base+"/evaluation", q, &out); err != nil {
		return Decision{}, err
	}
	if out.Decision == nil {
		return Decision{}, errNoDecision
	}
	return Decision{*out.Decision, out.Context}, nil
}

func (d *Decisions) EvaluateAll(ctx context.Context, questions []Question) ([]Decision, error) {
	if len(questions) == 0 {
		return nil, nil
	}
	var out struct {
		Evaluations []decision `json:"evaluations"`
	}
	if err := d.service.call(ctx, http.MethodPost, d.base+"/evaluations", map[string]any{"evaluations": questions}, &out); err != nil {
		return nil, err
	}
	if len(out.Evaluations) != len(questions) {
		return nil, errNoDecision
	}
	all := make([]Decision, len(questions))
	for i, e := range out.Evaluations {
		if e.Decision == nil {
			return nil, errNoDecision
		}
		all[i] = Decision{*e.Decision, e.Context}
	}
	return all, nil
}
