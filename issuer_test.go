package authzero

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	api      = "https://api.example.com/v1"
	clientID = "reports"
)

type fakeIssuer struct {
	*httptest.Server
	t        *testing.T
	key      *signingKey
	mu       sync.Mutex
	at       time.Time
	keys     []*signingKey
	hits     map[string]int
	down     bool
	metadata map[string]any
	form     url.Values
	header   http.Header
	answer   map[string]any
	status   int
}

func newKey(t *testing.T, id string) *signingKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newSigningKey(k, id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{t: t, key: newKey(t, "one"), at: time.Unix(1_800_000_000, 0), hits: map[string]int{}, status: http.StatusOK}
	f.keys = []*signingKey{f.key}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	f.metadata = map[string]any{
		"issuer": f.URL, "jwks_uri": f.URL + "/keys", "token_endpoint": f.URL + "/token", "introspection_endpoint": f.URL + "/introspect",
	}
	return f
}

func (f *fakeIssuer) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at
}

func (f *fakeIssuer) pass(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.at = f.at.Add(d)
}

func (f *fakeIssuer) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

func (f *fakeIssuer) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[r.URL.Path]++
	if f.down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/oauth-authorization-server":
		_ = json.NewEncoder(w).Encode(f.metadata)
	case "/keys":
		set := map[string][]jwk{"keys": {}}
		for _, k := range f.keys {
			public := k.public
			public.ID, public.Use, public.Algorithm = k.id, "sig", k.algorithm
			set["keys"] = append(set["keys"], public)
		}
		_ = json.NewEncoder(w).Encode(set)
	case "/token", "/introspect", "/access/v1/evaluation", "/access/v1/evaluations", "/api/v1/applications":
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www") {
			_ = r.ParseForm()
			f.form = r.PostForm
		} else {
			f.answer["got"] = r.ContentLength
		}
		f.header = r.Header.Clone()
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(f.answer)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeIssuer) claims(change map[string]any) map[string]any {
	now := f.now().Unix()
	c := map[string]any{
		"iss": f.URL, "sub": "user-1", "aud": api, "client_id": "web-app", "scope": "invoices:read invoices:write", "jti": "token-1", "iat": now, "exp": now + 3600,
	}
	maps.Copy(c, change)
	maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
	return c
}

func (f *fakeIssuer) token(change map[string]any) string {
	f.t.Helper()
	return f.signed(f.key, header{Type: "at+jwt", KeyID: f.key.id}, change)
}

func (f *fakeIssuer) signed(k *signingKey, h header, change map[string]any) string {
	f.t.Helper()
	t, err := k.sign(h, f.claims(change))
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}

func (f *fakeIssuer) verifier(change func(*VerifierConfig)) *Verifier {
	f.t.Helper()
	cfg := VerifierConfig{Issuer: f.URL, Audience: api, Now: f.now}
	if change != nil {
		change(&cfg)
	}
	v, err := NewVerifier(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func codeOf(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return "another error: " + err.Error()
	}
	return ""
}
