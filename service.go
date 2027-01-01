package authzero

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const refreshBefore = time.Minute

type ServiceConfig struct {
	Issuer     string
	ClientID   string
	Credential Credential
	Resource   string
	Scopes     []string
	DPoP       bool
	HTTPClient *http.Client
	Now        func() time.Time
}

type Service struct {
	cfg    ServiceConfig
	issuer *issuer
	key    *signingKey
	gate   gate
	token  AccessToken
}

type AccessToken struct {
	Value     string
	Type      string
	Scopes    []string
	ExpiresAt time.Time
	until     time.Time
}

func (AccessToken) String() string   { return "authzero.AccessToken" }
func (AccessToken) GoString() string { return "authzero.AccessToken" }

func NewService(cfg ServiceConfig) (*Service, error) {
	i, err := newIssuer(cfg.Issuer, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || cfg.Credential.missing() {
		return nil, errors.New("authzero: a service needs its client ID and a credential")
	}
	s := &Service{cfg: cfg, issuer: i, gate: newGate()}
	if cfg.DPoP {
		if s.key, err = freshKey(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) Token(ctx context.Context) (AccessToken, error) { return s.get(ctx, "") }

func (s *Service) get(ctx context.Context, refused string) (AccessToken, error) {
	if err := s.gate.enter(ctx); err != nil {
		return AccessToken{}, err
	}
	defer s.gate.leave()
	if s.token.Value != "" && s.token.Value != refused && s.issuer.now().Before(s.token.until) {
		return s.token, nil
	}
	s.token = AccessToken{}
	address, err := s.issuer.endpoint(ctx, "token endpoint", func(m serverMetadata) string { return m.Token })
	if err != nil {
		return AccessToken{}, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if s.cfg.Resource != "" {
		form.Set("resource", s.cfg.Resource)
	}
	if len(s.cfg.Scopes) > 0 {
		form.Set("scope", strings.Join(s.cfg.Scopes, " "))
	}
	now := s.issuer.now()
	a, err := post(ctx, s.issuer, s.cfg.Credential, s.cfg.ClientID, address, form, func(r *http.Request) error { return s.proves(r, "") })
	if err != nil {
		return AccessToken{}, err
	}
	if a.status != http.StatusOK {
		return AccessToken{}, problemOf(a)
	}
	want := schemeBearer
	if s.key != nil {
		want = schemeDPoP
	}
	s.token, _, err = tokenOf(a, want, now)
	return s.token, err
}

func tokenOf(a answer, want string, now time.Time) (AccessToken, string, error) {
	var in struct {
		Value   string   `json:"access_token"`
		Type    string   `json:"token_type"`
		Expires *float64 `json:"expires_in"`
		Scope   string   `json:"scope"`
		Refresh string   `json:"refresh_token"`
	}
	if json.Unmarshal(a.body, &in) != nil || in.Value == "" || !strings.EqualFold(in.Type, want) || in.Expires == nil || *in.Expires < 0 || *in.Expires > latest {
		return AccessToken{}, "", errors.New("authzero: the token endpoint answered without a usable token")
	}
	lifetime := time.Duration(*in.Expires) * time.Second
	ends := now.Add(lifetime)
	return AccessToken{Value: in.Value, Type: want, Scopes: strings.Fields(in.Scope), ExpiresAt: ends, until: ends.Add(-min(refreshBefore, lifetime/5))}, in.Refresh, nil
}

func (s *Service) proves(r *http.Request, token string) error {
	if s.key == nil {
		return nil
	}
	proof, err := s.key.proof(r.Method, r.URL, token, s.issuer.now())
	if err != nil {
		return err
	}
	r.Header.Set("DPoP", proof)
	return nil
}

func (s *Service) Authorize(r *http.Request) error {
	_, err := s.authorize(r, "")
	return err
}

func (s *Service) authorize(r *http.Request, refused string) (string, error) {
	t, err := s.get(r.Context(), refused)
	if err != nil {
		return "", err
	}
	r.Header.Set("Authorization", t.Type+" "+t.Value)
	return t.Value, s.proves(r, t.Value)
}

func (s *Service) call(ctx context.Context, method, address string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	refused := ""
	for {
		r, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		if in != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		token, err := s.authorize(r, refused)
		if err != nil {
			return err
		}
		a, err := send(s.issuer.http, r)
		if err != nil {
			return err
		}
		if a.status == http.StatusUnauthorized && refused == "" {
			refused = token
			continue
		}
		if a.status < 200 || a.status > 299 {
			return problemOf(a)
		}
		if out == nil || len(a.body) == 0 {
			return nil
		}
		if json.Unmarshal(a.body, out) != nil {
			return errors.New("authzero: the answer is not the expected JSON")
		}
		return nil
	}
}
