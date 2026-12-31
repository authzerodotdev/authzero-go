package authzero

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	answerKept = 10 * time.Second
	maxAnswers = 10_000
	mediaForm  = "application/x-www-form-urlencoded"
)

type kept struct {
	token *Token
	until time.Time
}

type answers struct {
	mu  sync.Mutex
	all map[string]kept
}

func newAnswers() *answers { return &answers{all: map[string]kept{}} }

func (a *answers) get(id string, now time.Time) (kept, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.all[id]
	return k, ok && now.Before(k.until)
}

func (a *answers) put(id string, k kept, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.all) >= maxAnswers {
		for id, old := range a.all {
			if !now.Before(old.until) {
				delete(a.all, id)
			}
		}
		if len(a.all) >= maxAnswers {
			clear(a.all)
		}
	}
	a.all[id] = k
}

func (v *Verifier) introspect(ctx context.Context, token string) (*Token, error) {
	inactive := refuse(CodeInvalidToken, "it is not active")
	if v.credential.missing() || token == "" || len(token) > maxToken {
		return nil, refuse(CodeInvalidToken, errNoJWT.Error())
	}
	id, now := hash64([]byte(token)), v.now()
	if k, ok := v.answers.get(id, now); ok {
		if k.token == nil {
			return nil, inactive
		}
		t := *k.token
		return &t, nil
	}
	address, err := v.issuer.endpoint(ctx, "introspection endpoint", func(m serverMetadata) string { return m.Introspection })
	if err != nil {
		return nil, err
	}
	a, err := post(ctx, v.issuer, v.credential, v.clientID, address, url.Values{"token": {token}, "token_type_hint": {"access_token"}}, nil)
	if err != nil {
		return nil, err
	}
	var said struct {
		Active *bool `json:"active"`
	}
	if a.status != http.StatusOK || json.Unmarshal(a.body, &said) != nil || said.Active == nil {
		return nil, fmt.Errorf("authzero: the token could not be introspected: %w", problemOf(a))
	}
	until := now.Add(answerKept)
	if !*said.Active {
		v.answers.put(id, kept{until: until}, now)
		return nil, inactive
	}
	t, err := v.claims(a.body, false)
	if err != nil {
		return nil, err
	}
	if !now.Before(t.ExpiresAt) {
		return nil, refuse(CodeInvalidToken, "it has expired")
	}
	if t.ExpiresAt.Before(until) {
		until = t.ExpiresAt
	}
	v.answers.put(id, kept{t, until}, now)
	out := *t
	return &out, nil
}

func post(ctx context.Context, i *issuer, c Credential, clientID, address string, form url.Values, set func(*http.Request) error) (answer, error) {
	authenticate, err := c.authenticate(form, clientID, i.name, i.now())
	if err != nil {
		return answer{}, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, err
	}
	r.Header.Set("Content-Type", mediaForm)
	authenticate(r)
	if set != nil {
		if err := set(r); err != nil {
			return answer{}, err
		}
	}
	return send(i.http, r)
}
