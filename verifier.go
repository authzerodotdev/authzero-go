package authzero

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	leeway   = 30 * time.Second
	latest   = 1 << 40
	typToken = "at+jwt"
	typProof = "dpop+jwt"
)

var signedWith = []string{"ES256", "RS256"}

type VerifierConfig struct {
	Issuer      string
	Audience    string
	Scopes      []string
	Algorithms  []string
	RequireDPoP bool
	ClientID    string
	Credential  Credential
	Proofs      SeenStore
	HTTPClient  *http.Client
	Now         func() time.Time
}

type Verifier struct {
	issuer     *issuer
	keys       *keySet
	audience   string
	origin     *url.URL
	scopes     []string
	algorithms []string
	requires   bool
	clientID   string
	credential Credential
	proofs     SeenStore
	answers    *answers
	now        func() time.Time
}

type Token struct {
	ID                   string
	Subject              string
	ClientID             string
	Tenant               string
	Scopes               []string
	Entitlements         []string
	Actor                *Actor
	AuthorizationDetails []map[string]any
	IssuedAt             time.Time
	ExpiresAt            time.Time
	KeyThumbprint        string
	Claims               json.RawMessage
}

type Actor struct {
	Subject string `json:"sub"`
	Actor   *Actor `json:"act,omitempty"`
}

func (t *Token) Has(scope string) bool { return slices.Contains(t.Scopes, scope) }

func (t *Token) Actors() []string {
	var out []string
	for a := t.Actor; a != nil; a = a.Actor {
		out = append(out, a.Subject)
	}
	return out
}

func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	i, err := newIssuer(cfg.Issuer, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	origin, err := parseAddress("the audience", cfg.Audience)
	if err != nil {
		return nil, err
	}
	if !cfg.Credential.missing() && cfg.ClientID == "" {
		return nil, errors.New("authzero: a credential needs its client ID")
	}
	v := &Verifier{
		issuer: i, audience: cfg.Audience, origin: origin, scopes: cfg.Scopes, algorithms: cfg.Algorithms, requires: cfg.RequireDPoP,
		clientID: cfg.ClientID, credential: cfg.Credential, proofs: cfg.Proofs, answers: newAnswers(), now: i.now,
	}
	if len(v.algorithms) == 0 {
		v.algorithms = signedWith
	}
	for _, a := range v.algorithms {
		if _, known := algorithms[a]; !known {
			return nil, errors.New("authzero: the algorithm " + a + " is not known")
		}
	}
	if v.proofs == nil {
		v.proofs = NewMemoryStore(v.now)
	}
	v.keys = newKeySet(i.http, i.now, func(ctx context.Context) (string, error) {
		return i.endpoint(ctx, "key set", func(m serverMetadata) string { return m.KeySet })
	})
	return v, nil
}

func (v *Verifier) Verify(ctx context.Context, token string, scopes ...string) (*Token, error) {
	t, err := v.read(ctx, token)
	if err != nil {
		return nil, err
	}
	if t.KeyThumbprint != "" || v.requires {
		return nil, refuse(CodeInvalidProof, "the token needs a proof, so the whole request has to be checked")
	}
	if err := allows(t, scopes); err != nil {
		return nil, err
	}
	return t, nil
}

func (v *Verifier) VerifyRequest(r *http.Request, scopes ...string) (*Token, error) {
	scheme, token, err := presented(r.Header)
	if err != nil {
		return nil, err
	}
	t, err := v.read(r.Context(), token)
	if err != nil {
		return nil, err
	}
	bound := t.KeyThumbprint != ""
	switch {
	case bound != (scheme == schemeDPoP):
		return nil, refuse(CodeInvalidToken, "the scheme does not fit the token")
	case v.requires && !bound:
		return nil, refuse(CodeInvalidToken, "the token is not bound to a key")
	case bound:
		if err := v.prove(r.Context(), r.Header.Values("DPoP"), r.Method, requestPath(r), token, t.KeyThumbprint); err != nil {
			return nil, err
		}
	}
	if err := allows(t, scopes); err != nil {
		return nil, err
	}
	return t, nil
}

func requestPath(r *http.Request) string {
	if u, err := url.ParseRequestURI(r.RequestURI); err == nil {
		return u.EscapedPath()
	}
	return r.URL.EscapedPath()
}

func allows(t *Token, scopes []string) error {
	for _, s := range scopes {
		if !t.Has(s) {
			return refuse(CodeInsufficientScope, "the token does not have the scope "+s)
		}
	}
	return nil
}

const (
	schemeBearer = "Bearer"
	schemeDPoP   = "DPoP"
)

func presented(h http.Header) (scheme, token string, err error) {
	all := h.Values("Authorization")
	if len(all) == 0 {
		return "", "", refuse(CodeMissingToken, "there is no token")
	}
	scheme, token, _ = strings.Cut(all[0], " ")
	token = strings.TrimLeft(token, " ")
	for _, known := range []string{schemeBearer, schemeDPoP} {
		if len(all) == 1 && strings.EqualFold(scheme, known) && token != "" && !strings.ContainsAny(token, " ,\t") {
			return known, token, nil
		}
	}
	return "", "", refuse(CodeInvalidToken, "the Authorization header holds no token")
}

func (v *Verifier) read(ctx context.Context, token string) (*Token, error) {
	if !isJWT(token) {
		return v.introspect(ctx, token)
	}
	t, err := parseJWT(token)
	switch {
	case err != nil:
		return nil, refuse(CodeInvalidToken, err.Error())
	case !t.is(typToken):
		return nil, refuse(CodeInvalidToken, "it is not an access token")
	case !slices.Contains(v.algorithms, t.header.Algorithm):
		return nil, refuse(CodeInvalidToken, errAlgo.Error())
	}
	key, err := v.key(ctx, t.header)
	if err != nil {
		return nil, err
	}
	if err := t.verify(key, v.algorithms); err != nil {
		return nil, refuse(CodeInvalidToken, err.Error())
	}
	return v.claims(t.payload, true)
}

func (v *Verifier) key(ctx context.Context, h header) (crypto.PublicKey, error) {
	if h.KeyID == "" {
		return nil, refuse(CodeInvalidToken, "the token names no key")
	}
	find := func(keys []jwk) int {
		return slices.IndexFunc(keys, func(k jwk) bool { return k.ID == h.KeyID && (k.Use == "" || k.Use == "sig") })
	}
	keys, err := v.keys.get(ctx, func(keys []jwk) bool { return find(keys) >= 0 })
	if err != nil {
		return nil, err
	}
	i := find(keys)
	if i < 0 {
		return nil, refuse(CodeInvalidToken, "the key of the token is unknown")
	}
	if a := keys[i].Algorithm; a != "" && a != h.Algorithm {
		return nil, refuse(CodeInvalidToken, errKey.Error())
	}
	public, err := keys[i].public()
	if err != nil {
		return nil, refuse(CodeInvalidToken, errKey.Error())
	}
	return public, nil
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

type claims struct {
	Issuer       string            `json:"iss"`
	Subject      string            `json:"sub"`
	Audience     audience          `json:"aud"`
	ClientID     string            `json:"client_id"`
	Scope        string            `json:"scope"`
	ID           string            `json:"jti"`
	Tenant       string            `json:"tenant_id"`
	Entitlements []string          `json:"entitlements"`
	Actor        *Actor            `json:"act"`
	Details      []map[string]any  `json:"authorization_details"`
	ExpiresAt    float64           `json:"exp"`
	IssuedAt     float64           `json:"iat"`
	NotBefore    float64           `json:"nbf"`
	Confirmation map[string]string `json:"cnf"`
}

func moment(seconds float64) time.Time { return time.Unix(int64(seconds), 0) }

func (v *Verifier) claims(payload []byte, signed bool) (*Token, error) {
	var c claims
	var given map[string]json.RawMessage
	if json.Unmarshal(payload, &c) != nil || json.Unmarshal(payload, &given) != nil {
		return nil, refuse(CodeInvalidToken, "the claims cannot be read")
	}
	now := v.now()
	thumbprint := c.Confirmation["jkt"]
	named := func(claim string) bool { return signed || given[claim] != nil }
	reason := ""
	switch {
	case c.Issuer != v.issuer.name && named("iss"):
		reason = "it is from another issuer"
	case !slices.Contains(c.Audience, v.audience):
		reason = "it is for another audience"
	case c.ExpiresAt <= 0 || c.ExpiresAt > latest || !now.Before(moment(c.ExpiresAt).Add(leeway)):
		reason = "it has expired"
	case c.IssuedAt <= 0 && named("iat") || c.IssuedAt > latest || moment(c.IssuedAt).After(now.Add(leeway)):
		reason = "it was not issued yet"
	case c.NotBefore > latest || moment(c.NotBefore).After(now.Add(leeway)):
		reason = "it is not valid yet"
	case signed && (c.Subject == "" || c.ClientID == "" || c.ID == ""):
		reason = "a claim is missing"
	case given["cnf"] != nil && (thumbprint == "" || len(c.Confirmation) != 1):
		reason = "it is bound in a way that cannot be checked"
	}
	if reason != "" {
		return nil, refuse(CodeInvalidToken, reason)
	}
	return &Token{
		ID: c.ID, Subject: c.Subject, ClientID: c.ClientID, Tenant: c.Tenant, Scopes: strings.Fields(c.Scope), Entitlements: c.Entitlements,
		Actor: c.Actor, AuthorizationDetails: c.Details, IssuedAt: moment(c.IssuedAt), ExpiresAt: moment(c.ExpiresAt), KeyThumbprint: thumbprint, Claims: payload,
	}, nil
}
