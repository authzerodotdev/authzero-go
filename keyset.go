package authzero

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	keysFresh    = 5 * time.Minute
	keysUsable   = time.Hour
	keysInterval = time.Minute
	keysRetry    = 5 * time.Second
	maxKeys      = 100
)

type keySet struct {
	http   *http.Client
	now    func() time.Time
	locate func(context.Context) (string, error)

	gate    gate
	keys    []jwk
	loaded  time.Time
	tried   time.Time
	failure error
}

func newKeySet(c *http.Client, now func() time.Time, locate func(context.Context) (string, error)) *keySet {
	return &keySet{http: c, now: now, locate: locate, gate: newGate()}
}

func (s *keySet) get(ctx context.Context, enough func([]jwk) bool) ([]jwk, error) {
	if err := s.gate.enter(ctx); err != nil {
		return nil, err
	}
	defer s.gate.leave()
	now := s.now()
	fresh := s.keys != nil && now.Sub(s.loaded) < keysFresh
	if fresh && enough(s.keys) {
		return s.keys, nil
	}
	wait := keysRetry
	if fresh {
		wait = keysInterval
	}
	if s.tried.IsZero() || now.Sub(s.tried) >= wait {
		keys, err := s.load(ctx)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.tried, s.failure = now, err
		if err == nil {
			s.keys, s.loaded = keys, now
		}
	}
	if s.keys != nil && now.Sub(s.loaded) < keysUsable {
		return s.keys, nil
	}
	if s.failure == nil {
		return nil, errors.New("authzero: the keys are too old")
	}
	return nil, s.failure
}

func (s *keySet) load(ctx context.Context) ([]jwk, error) {
	address, err := s.locate(ctx)
	if err != nil {
		return nil, err
	}
	a, err := fetch(ctx, s.http, address)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys *[]jwk `json:"keys"`
	}
	if a.status != http.StatusOK || json.Unmarshal(a.body, &set) != nil || set.Keys == nil || len(*set.Keys) > maxKeys {
		return nil, fmt.Errorf("authzero: %s answered %d and no key set", address, a.status)
	}
	return *set.Keys, nil
}
