package authzero

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func (f *fakeIssuer) service(change func(*ServiceConfig)) ServiceConfig {
	cfg := ServiceConfig{Issuer: f.URL, ClientID: clientID, Credential: ClientSecret("pa55word"), Now: f.now}
	if change != nil {
		change(&cfg)
	}
	return cfg
}

func (f *fakeIssuer) gives(answer map[string]any) {
	f.set(func() { f.answer, f.status = answer, http.StatusOK })
}

func bearer(value string) map[string]any {
	return map[string]any{"access_token": value, "token_type": "Bearer", "expires_in": 300, "scope": "a b"}
}

func (f *fakeIssuer) read(t *testing.T, token string, key *signingKey) (header, map[string]any) {
	t.Helper()
	j, err := parseJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.public.public()
	if err != nil || j.verify(public, provedWith) != nil {
		t.Fatalf("%v, or the signature is wrong", err)
	}
	var c map[string]any
	if err := json.Unmarshal(j.payload, &c); err != nil {
		t.Fatal(err)
	}
	return j.header, c
}

func TestAServiceGetsATokenAndKeepsIt(t *testing.T) {
	f := newFakeIssuer(t)
	f.gives(bearer("first"))
	s, err := NewService(f.service(func(c *ServiceConfig) { c.Resource, c.Scopes = api, []string{"a", "b"} }))
	if err != nil {
		t.Fatal(err)
	}
	want := func(value string, requests int) {
		t.Helper()
		got, err := s.Token(t.Context())
		if err != nil || got.Value != value || f.count("/token") != requests {
			t.Fatalf("%q after %d requests, %v", got.Value, f.count("/token"), err)
		}
	}
	want("first", 1)
	user, password, _ := (&http.Request{Header: f.header}).BasicAuth()
	if user != clientID || password != "pa55word" || f.form.Get("grant_type") != "client_credentials" || f.form.Get("resource") != api || f.form.Get("scope") != "a b" {
		t.Errorf("%q %q %v", user, password, f.form)
	}
	f.gives(bearer("second"))
	f.pass(239 * time.Second)
	want("first", 1)
	f.pass(time.Second)
	want("second", 2)
	if got, _ := s.Token(t.Context()); !got.ExpiresAt.Equal(f.now().Add(5*time.Minute)) || len(got.Scopes) != 2 || strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got), "second") {
		t.Errorf("%v", got)
	}
}

func TestOneRequestForATokenAtATime(t *testing.T) {
	f := newFakeIssuer(t)
	f.gives(bearer("first"))
	s, err := NewService(f.service(nil))
	if err != nil {
		t.Fatal(err)
	}
	var all sync.WaitGroup
	for range 50 {
		all.Go(func() {
			if got, err := s.Token(t.Context()); err != nil || got.Value != "first" {
				t.Error(got, err)
			}
		})
	}
	all.Wait()
	if n := f.count("/token"); n != 1 {
		t.Errorf("%d requests", n)
	}
}

func TestAServiceSignsWithItsKey(t *testing.T) {
	f := newFakeIssuer(t)
	key := newKey(t, "key-1")
	f.gives(map[string]any{"access_token": "bound", "token_type": "DPoP", "expires_in": 300})
	s, err := NewService(f.service(func(c *ServiceConfig) { c.Credential, c.DPoP = Credential{key: key}, true }))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://api.example.com/v1/a%20b?x=1", nil)
	if err := s.Authorize(r); err != nil {
		t.Fatal(err)
	}
	h, c := f.read(t, f.form.Get("client_assertion"), key)
	now := float64(f.now().Unix())
	if h.KeyID != "key-1" || c["iss"] != clientID || c["sub"] != clientID || c["aud"] != f.URL || c["iat"] != now || c["exp"] != now+60 || len(c["jti"].(string)) < 20 {
		t.Errorf("%+v %v", h, c)
	}
	if f.form.Get("client_id") != clientID || f.form.Get("client_assertion_type") != assertionType || f.header.Get("Authorization") != "" {
		t.Errorf("%v %v", f.form, f.header)
	}
	if h, c = f.read(t, f.header.Get("DPoP"), s.key); h.Type != "dpop+jwt" || c["htm"] != "POST" || c["htu"] != f.URL+"/token" || c["ath"] != nil {
		t.Errorf("%+v %v", h, c)
	}
	if _, c = f.read(t, r.Header.Get("DPoP"), s.key); r.Header.Get("Authorization") != "DPoP bound" || c["htm"] != "PUT" || c["htu"] != "https://api.example.com/v1/a%20b" || c["ath"] != hash64([]byte("bound")) {
		t.Errorf("%v %v", r.Header, c)
	}
}

func TestNoTokenIsAnError(t *testing.T) {
	f := newFakeIssuer(t)
	s, err := NewService(f.service(nil))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func() {
		f.answer, f.status = map[string]any{"error": "invalid_client", "error_description": "No."}, http.StatusUnauthorized
	})
	var p *Problem
	if _, err := s.Token(t.Context()); !errors.As(err, &p) || p.Status != 401 || p.Code != "invalid_client" || p.Detail != "No." {
		t.Errorf("%v", err)
	}
	for name, a := range map[string]map[string]any{
		"another type": {"access_token": "a", "token_type": "DPoP", "expires_in": 300}, "no token": {"token_type": "Bearer", "expires_in": 300},
		"no lifetime": {"access_token": "a", "token_type": "Bearer"},
	} {
		f.gives(a)
		if got, err := s.Token(t.Context()); err == nil || got.Value != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*ServiceConfig){
		"no client": func(c *ServiceConfig) { c.ClientID = "" }, "no credential": func(c *ServiceConfig) { c.Credential = Credential{} },
		"plain http": func(c *ServiceConfig) { c.Issuer = "http://application.example.com" },
	} {
		if _, err := NewService(f.service(change)); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestPrivateKeys(t *testing.T) {
	small, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	long, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	enc := raw64.EncodeToString
	rsaJWK := fmt.Sprintf(`{"kty":"RSA","kid":"r","n":%q,"e":"AQAB","d":%q,"p":%q,"q":%q}`, enc(long.N.Bytes()), enc(long.D.Bytes()), enc(long.Primes[0].Bytes()), enc(long.Primes[1].Bytes()))
	d, _ := p384.Bytes()
	point, _ := p384.PublicKey.Bytes()
	ecJWK := fmt.Sprintf(`{"kty":"EC","crv":"P-384","kid":"e","x":%q,"y":%q,"d":%q}`, enc(point[1:49]), enc(point[49:]), enc(d))
	for want, raw := range map[string][]byte{"ES384": pkcs8(p384), "RS256": pkcs8(long), "RS256 r": []byte(rsaJWK), "ES384 e": []byte(ecJWK)} {
		c, err := PrivateKey(raw)
		if err != nil {
			t.Errorf("%s: %v", want, err)
			continue
		}
		token, err := c.key.sign(header{Type: "JWT"}, map[string]any{"a": 1})
		if got := strings.TrimSpace(c.key.algorithm + " " + c.key.id); got != want || err != nil {
			t.Errorf("%s, want %s, %v", got, want, err)
		}
		(&fakeIssuer{}).read(t, token, c.key)
		if text := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(text, "key:") {
			t.Errorf("a credential prints itself: %s", text)
		}
	}
	for name, raw := range map[string]string{
		"nothing": "", "a small curve": string(pkcs8(small)), "a public key": `{"kty":"EC","crv":"P-256","x":"a","y":"b"}`,
		"another private part": strings.Replace(ecJWK, `"d":"`+enc(d), `"d":"`+enc(append([]byte{0, 1}, d[2:]...)), 1),
	} {
		if _, err := PrivateKey([]byte(raw)); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestDecisions(t *testing.T) {
	f := newFakeIssuer(t)
	calls := 0
	server := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-authorization-server" || r.URL.Path == "/token" {
			f.ServeHTTP(w, r)
			return
		}
		calls++
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Header.Get("Authorization") != "Bearer first" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch string(body["action"]) {
		case `{"name":"view"}`:
			_, _ = w.Write([]byte(`{"decision":true,"context":{"reason":"role_grants_action"}}`))
		case `{"name":"edit"}`:
			_, _ = w.Write([]byte(`{"decision":false}`))
		case `{"name":"text"}`:
			_, _ = w.Write([]byte(`{"decision":"true"}`))
		case `{"name":"nothing"}`:
			_, _ = w.Write([]byte(`{}`))
		case `{"name":"broken"}`:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"decision":true}`))
		default:
			_, _ = w.Write([]byte(`{"evaluations":[{"decision":true},{"decision":false}]}`))
		}
	}
	f.Config.Handler = http.HandlerFunc(server)
	f.gives(bearer("first"))
	d, err := NewDecisions(f.service(nil))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(action string) Question {
		return Question{Subject: Entity{Type: "user", ID: "user-1"}, Action: Action{Name: action}, Resource: Entity{Type: "document", ID: "a"}}
	}
	if got, err := d.Evaluate(t.Context(), ask("view")); err != nil || !got.Allowed || got.Context["reason"] != "role_grants_action" {
		t.Errorf("%+v %v", got, err)
	}
	if f.form.Get("resource") != f.URL+"/access" || f.form.Get("scope") != "authzero:evaluate" {
		t.Errorf("%v", f.form)
	}
	if got, err := d.Evaluate(t.Context(), ask("edit")); err != nil || got.Allowed {
		t.Errorf("%+v %v", got, err)
	}
	for _, action := range []string{"text", "nothing", "broken"} {
		if got, err := d.Evaluate(t.Context(), ask(action)); err == nil || got.Allowed {
			t.Errorf("%s: %+v %v", action, got, err)
		}
	}
	if got, err := d.EvaluateAll(t.Context(), []Question{ask("view"), ask("edit")}); err != nil || len(got) != 2 || !got[0].Allowed || got[1].Allowed {
		t.Errorf("%+v %v", got, err)
	}
	if got, err := d.EvaluateAll(t.Context(), []Question{ask("view"), ask("edit"), ask("view")}); err == nil || got != nil {
		t.Errorf("one answer is missing: %+v %v", got, err)
	}
	was := calls
	if got, err := d.EvaluateAll(t.Context(), nil); err != nil || got != nil || calls != was {
		t.Errorf("nothing to ask: %+v %v", got, err)
	}
}

func TestManagement(t *testing.T) {
	f := newFakeIssuer(t)
	tokens, refused := 0, 0
	f.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokens++
			f.gives(map[string]any{"access_token": fmt.Sprint("token-", tokens), "token_type": "DPoP", "expires_in": 300})
			f.ServeHTTP(w, r)
		case !strings.HasPrefix(r.URL.Path, "/api/v1/"):
			f.ServeHTTP(w, r)
		case r.Header.Get("DPoP") == "" || r.Header.Get("Authorization") == "DPoP token-1":
			refused++
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/missing":
			w.Header().Set("Retry-After", "7")
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"title":"Not Found","status":404,"code":"not_found","detail":"There is no such application."}`))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": in["name"], "query": r.URL.RawQuery})
		}
	})
	m, err := NewManagement(f.service(nil))
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Name, Query string }
	if err := m.Do(t.Context(), http.MethodPost, "/applications?limit=2", map[string]string{"name": "north"}, &out); err != nil || out.Name != "north" || out.Query != "limit=2" {
		t.Fatalf("%+v %v", out, err)
	}
	if tokens != 2 || refused != 1 || f.form.Get("resource") != f.URL+"/api" || f.form.Get("scope") != "op:manage" {
		t.Errorf("%d tokens, %d refused, %v", tokens, refused, f.form)
	}
	var p *Problem
	err = m.Do(t.Context(), http.MethodGet, "/missing", nil, nil)
	if !errors.As(err, &p) || p.Status != 404 || p.Code != "not_found" || p.RetryAfter != 7*time.Second || err.Error() != "authzero: 404 not_found: There is no such application." {
		t.Errorf("%v", err)
	}
	if err := m.Do(t.Context(), http.MethodDelete, "/applications", nil, &out); err != nil {
		t.Error(err)
	}
	if err := m.Do(t.Context(), http.MethodGet, "applications", nil, nil); err == nil {
		t.Error("a path without a slash")
	}
	for _, path := range []string{"/", "/applications/", "/applications//users", "/applications/a/..", "/applications/a/%2E./b", "/a/./b", "/a/..?b=c", "/a/%zz"} {
		if err := m.Do(t.Context(), http.MethodDelete, path, nil, nil); err == nil || !strings.Contains(err.Error(), "only dots") {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, name := range []string{"..", ".", ""} {
		if err := m.MCPServers("north").DeleteTool(t.Context(), "support", name); err == nil || !strings.Contains(err.Error(), "only dots") {
			t.Errorf("%q: %v", name, err)
		}
	}
	if m, err := NewManagement(ServiceConfig{ClientID: clientID, Credential: ClientSecret("a")}); err != nil || m.base != "https://console.authzero.dev/api/v1" {
		t.Errorf("%+v %v", m, err)
	}
	if _, err := url.Parse(m.base); err != nil {
		t.Error(err)
	}
}

func TestTheMemoryStoreForgets(t *testing.T) {
	now := time.Unix(0, 0)
	s := NewMemoryStore(func() time.Time { return now })
	add := func(id string) bool {
		fresh, err := s.Add(t.Context(), id, now.Add(time.Minute))
		return fresh && err == nil
	}
	if !add("a") || add("a") || !add("b") {
		t.Error("an ID counts once")
	}
	if _ = s.Remove(t.Context(), "a"); !add("a") {
		t.Error("a removed ID can come again")
	}
	for i := range cleanAt * 3 {
		add(fmt.Sprint(i))
	}
	now = now.Add(time.Minute)
	for i := range cleanAt * 4 {
		if !add(fmt.Sprint(i)) {
			t.Fatal("an old ID counts")
		}
		now = now.Add(time.Second)
	}
	if len(s.until) > 2*cleanAt {
		t.Errorf("%d IDs are kept", len(s.until))
	}
}
