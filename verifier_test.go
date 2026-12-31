package authzero

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAVerifiedTokenSaysWhoCalls(t *testing.T) {
	f := newFakeIssuer(t)
	got, err := f.verifier(nil).Verify(t.Context(), f.token(map[string]any{
		"tenant_id": "tenant-1", "entitlements": []string{"invoices:read"}, "aud": []string{"https://other.example.com", api},
		"act":                   map[string]any{"sub": "agent-1", "act": map[string]any{"sub": "agent-2"}},
		"authorization_details": []any{map[string]any{"type": "payment", "amount": 12.5}},
	}), "invoices:read")
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "user-1" || got.ClientID != "web-app" || got.Tenant != "tenant-1" || got.ID != "token-1" || !got.Has("invoices:write") || got.Has("admin") ||
		!got.ExpiresAt.Equal(f.now().Add(time.Hour)) || !got.IssuedAt.Equal(f.now()) {
		t.Errorf("%+v", got)
	}
	if !reflect.DeepEqual(got.Actors(), []string{"agent-1", "agent-2"}) || !reflect.DeepEqual(got.Entitlements, []string{"invoices:read"}) {
		t.Errorf("actors %v, entitlements %v", got.Actors(), got.Entitlements)
	}
	if !reflect.DeepEqual(got.AuthorizationDetails, []map[string]any{{"type": "payment", "amount": 12.5}}) {
		t.Errorf("details %v", got.AuthorizationDetails)
	}
}

func TestRefusedTokens(t *testing.T) {
	f := newFakeIssuer(t)
	now := f.now().Unix()
	good := f.token(nil)
	parts := strings.Split(good, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt","kid":"one"}`))
	stranger := newKey(t, "one")
	ed, err := parsePrivateKey([]byte(`{"kty":"OKP","crv":"Ed25519","kid":"ed","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
	if err != nil {
		t.Fatal(err)
	}
	f.keys = append(f.keys, ed)
	v := f.verifier(nil)
	at := func(change map[string]any) string { return f.token(change) }
	for name, token := range map[string]string{
		"expired":                      at(map[string]any{"exp": now - 60}),
		"without an end":               at(map[string]any{"exp": nil}),
		"from another issuer":          at(map[string]any{"iss": "https://other.example.com"}),
		"without an issuer":            at(map[string]any{"iss": nil}),
		"for another audience":         at(map[string]any{"aud": "https://api.example.com"}),
		"without an audience":          at(map[string]any{"aud": nil}),
		"issued in the future":         at(map[string]any{"iat": now + 60}),
		"without the time of issue":    at(map[string]any{"iat": nil}),
		"not valid yet":                at(map[string]any{"nbf": now + 60}),
		"without a subject":            at(map[string]any{"sub": nil}),
		"without a client":             at(map[string]any{"client_id": nil}),
		"without an ID":                at(map[string]any{"jti": nil}),
		"bound to a certificate":       at(map[string]any{"cnf": map[string]any{"x5t#S256": "abc"}}),
		"bound in two ways":            at(map[string]any{"cnf": map[string]any{"jkt": "abc", "x5t#S256": "abc"}}),
		"with an end as text":          at(map[string]any{"exp": "tomorrow"}),
		"with an end far too large":    at(map[string]any{"exp": 1e300}),
		"bound to nothing":             at(map[string]any{"cnf": json.RawMessage("null")}),
		"with a list as scope":         at(map[string]any{"scope": []string{"admin"}}),
		"with an actor as text":        at(map[string]any{"act": "agent"}),
		"with a line break":            good[:len(good)-4] + "\n" + good[len(good)-4:],
		"an ID token":                  f.signed(f.key, header{Type: "JWT", KeyID: "one"}, nil),
		"without a type":               f.signed(f.key, header{KeyID: "one"}, nil),
		"without the ID of the key":    f.signed(f.key, header{Type: "at+jwt"}, nil),
		"with an unknown key":          f.signed(stranger, header{Type: "at+jwt", KeyID: "two"}, nil),
		"signed by a stranger":         f.signed(stranger, header{Type: "at+jwt", KeyID: "one"}, nil),
		"with an algorithm not listed": f.signed(ed, header{Type: "at+jwt", KeyID: "ed"}, nil),
		"with a critical header":       f.signed(f.key, header{Type: "at+jwt", KeyID: "one", Critical: []byte(`["b64"]`)}, nil),
		"without a signature":          parts[0] + "." + parts[1] + ".",
		"with the algorithm none":      none + "." + parts[1] + ".",
		"with other claims":            parts[0] + "." + strings.Split(at(map[string]any{"scope": "admin"}), ".")[1] + "." + parts[2],
		"not a JWT":                    "abc",
		"empty":                        "",
		"three empty parts":            "..",
		"far too long":                 good + strings.Repeat("A", 20_000),
	} {
		if got, err := v.Verify(t.Context(), token); codeOf(err) != CodeInvalidToken || got != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		} else if token != "" && len(token) > 5 && strings.Contains(err.Error(), token) {
			t.Errorf("%s: the error holds the token", name)
		}
	}
	if _, err := v.Verify(t.Context(), good); err != nil {
		t.Error(err)
	}
	if got, err := v.Verify(t.Context(), good, "invoices:read", "admin"); codeOf(err) != CodeInsufficientScope || got != nil {
		t.Errorf("without the scope: %+v %v", got, err)
	}
	if _, err := v.Verify(t.Context(), at(map[string]any{"exp": now - 20, "iat": now + 20, "nbf": now + 20})); err != nil {
		t.Errorf("clocks may differ a little: %v", err)
	}
}

func TestRS256AndNothingElse(t *testing.T) {
	f := newFakeIssuer(t)
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k, err := newSigningKey(raw, "rsa")
	if err != nil {
		t.Fatal(err)
	}
	f.keys = append(f.keys, k)
	token := f.signed(k, header{Type: "application/at+jwt", KeyID: "rsa"}, nil)
	if _, err := f.verifier(nil).Verify(t.Context(), token); err != nil {
		t.Error(err)
	}
	only := f.verifier(func(c *VerifierConfig) { c.Algorithms = []string{"ES256"} })
	if _, err := only.Verify(t.Context(), token); codeOf(err) != CodeInvalidToken {
		t.Error(err)
	}
	if _, err := NewVerifier(VerifierConfig{Issuer: f.URL, Audience: api, Algorithms: []string{"none"}}); err == nil {
		t.Error("none can be allowed")
	}
}

func TestKeysAreKeptAndLoadedAgain(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(nil)
	check := func(token, want string, loads int) {
		t.Helper()
		if _, err := v.Verify(t.Context(), token); codeOf(err) != want {
			t.Errorf("%v, want %q", err, want)
		}
		if n := f.count("/keys"); n != loads {
			t.Errorf("%d loads, want %d", n, loads)
		}
	}
	for range 3 {
		check(f.token(nil), "", 1)
	}
	next := newKey(t, "two")
	rotated := f.signed(next, header{Type: "at+jwt", KeyID: "two"}, nil)
	check(rotated, CodeInvalidToken, 1)
	f.set(func() { f.keys = []*signingKey{next, f.key} })
	f.pass(keysInterval)
	check(rotated, "", 2)
	unknown := f.signed(next, header{Type: "at+jwt", KeyID: "three"}, nil)
	for range 3 {
		check(unknown, CodeInvalidToken, 2)
	}
	f.set(func() { f.keys = []*signingKey{next} })
	f.pass(keysFresh)
	check(f.token(nil), CodeInvalidToken, 3)
	f.set(func() { f.down = true })
	f.pass(keysFresh)
	check(rotated, "", 4)
	check(rotated, "", 4)
	f.pass(keysUsable)
	if _, err := v.Verify(t.Context(), f.signed(next, header{Type: "at+jwt", KeyID: "two"}, nil)); err == nil || strings.HasPrefix(codeOf(err), "invalid") {
		t.Errorf("keys of an hour ago: %v", err)
	}
	f.set(func() { f.down = false })
	f.pass(keysRetry)
	check(f.signed(next, header{Type: "at+jwt", KeyID: "two"}, nil), "", f.count("/keys")+1)
}

func TestManyRequestsLoadTheKeysOnce(t *testing.T) {
	f := newFakeIssuer(t)
	v, token := f.verifier(nil), f.token(nil)
	var all sync.WaitGroup
	for range 50 {
		all.Go(func() {
			if _, err := v.Verify(t.Context(), token); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if n := f.count("/keys"); n != 1 {
		t.Errorf("%d loads", n)
	}
}

func TestTheIssuerHasToBeTheRightOne(t *testing.T) {
	f := newFakeIssuer(t)
	for name, change := range map[string]map[string]any{
		"another issuer":      {"issuer": "https://other.example.com"},
		"no key set":          {"jwks_uri": nil},
		"a key set over http": {"jwks_uri": "http://keys.example.com/"},
	} {
		was := f.metadata
		f.metadata = map[string]any{"issuer": f.URL, "jwks_uri": f.URL + "/keys"}
		for k, v := range change {
			f.metadata[k] = v
		}
		if _, err := f.verifier(nil).Verify(t.Context(), f.token(nil)); err == nil || strings.HasPrefix(codeOf(err), "invalid") {
			t.Errorf("%s: %v", name, err)
		}
		f.metadata = was
	}
	for _, issuer := range []string{"", "application.example.com", "http://application.example.com", "https://application.example.com/", "https://a:b@application.example.com", "https://application.example.com?x=1"} {
		if _, err := NewVerifier(VerifierConfig{Issuer: issuer, Audience: api}); err == nil {
			t.Errorf("the issuer %q is accepted", issuer)
		}
	}
}

func TestOpaqueTokensAreIntrospected(t *testing.T) {
	f := newFakeIssuer(t)
	answer := func(change map[string]any) map[string]any {
		c := f.claims(change)
		c["active"], c["token_type"] = true, "Bearer"
		return c
	}
	f.answer = answer(nil)
	if _, err := f.verifier(nil).Verify(t.Context(), "opaque"); codeOf(err) != CodeInvalidToken || f.count("/introspect") != 0 {
		t.Fatalf("without a credential: %v", err)
	}
	v := f.verifier(func(c *VerifierConfig) { c.ClientID, c.Credential = "my api", ClientSecret("a:b c") })
	for range 3 {
		if got, err := v.Verify(t.Context(), "opaque", "invoices:read"); err != nil || got.Subject != "user-1" {
			t.Fatalf("%+v %v", got, err)
		}
	}
	r := &http.Request{Header: f.header}
	user, password, _ := r.BasicAuth()
	if f.count("/introspect") != 1 || f.form.Get("token") != "opaque" || user != "my+api" || password != "a%3Ab+c" {
		t.Errorf("%d requests, %v, %q %q", f.count("/introspect"), f.form, user, password)
	}
	f.set(func() { f.answer = map[string]any{"active": false} })
	f.pass(answerKept)
	for range 2 {
		if _, err := v.Verify(t.Context(), "opaque"); codeOf(err) != CodeInvalidToken {
			t.Errorf("revoked: %v", err)
		}
	}
	if f.count("/introspect") != 2 {
		t.Errorf("%d requests", f.count("/introspect"))
	}
	now := f.now().Unix()
	short := answer(map[string]any{"exp": now + 4})
	f.set(func() { f.answer = short })
	if _, err := v.Verify(t.Context(), "short"); err != nil {
		t.Error(err)
	}
	f.pass(4 * time.Second)
	if _, err := v.Verify(t.Context(), "short"); codeOf(err) != CodeInvalidToken || f.count("/introspect") != 4 {
		t.Errorf("an answer is kept past the end: %v", err)
	}
	for name, change := range map[string]map[string]any{
		"another audience": {"aud": "https://other.example.com"}, "no audience": {"aud": nil}, "another issuer": {"iss": "https://other.example.com"},
		"no end": {"exp": nil}, "an empty issuer": {"iss": ""}, "an issue at zero": {"iat": 0}, "a certificate": {"cnf": map[string]any{"x5t#S256": "a"}},
	} {
		said := answer(change)
		f.set(func() { f.answer = said })
		if _, err := v.Verify(t.Context(), name); codeOf(err) != CodeInvalidToken {
			t.Errorf("%s: %v", name, err)
		}
	}
	asked := f.count("/introspect")
	if _, err := v.Verify(t.Context(), ""); codeOf(err) != CodeInvalidToken || f.count("/introspect") != asked {
		t.Errorf("an empty token: %v", err)
	}
	f.set(func() { f.answer, f.status = map[string]any{"error": "invalid_client"}, http.StatusUnauthorized })
	if _, err := v.Verify(t.Context(), "failed"); err == nil || !strings.Contains(err.Error(), "invalid_client") || strings.HasPrefix(codeOf(err), "invalid") {
		t.Errorf("a failed introspection: %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{Issuer: f.URL, Audience: api, Credential: ClientSecret("x")}); err == nil {
		t.Error("a credential without its client")
	}
}

func TestProofs(t *testing.T) {
	f := newFakeIssuer(t)
	device, other := newKey(t, ""), newKey(t, "")
	token := f.token(map[string]any{"cnf": map[string]any{"jkt": device.public.thumbprint()}})
	address := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	here := address("https://api.example.com/v1/invoices")
	prove := func(k *signingKey, method string, u *url.URL, token string, at time.Time) string {
		p, err := k.proof(method, u, token, at)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := func() string { return prove(device, "GET", here, token, f.now()) }
	custom := func(h header, change map[string]any) string {
		public, _ := json.Marshal(device.public)
		if h.Key == nil {
			h.Key = public
		}
		c := map[string]any{"htm": "GET", "htu": here.String(), "jti": "p", "iat": f.now().Unix(), "ath": hash64([]byte(token))}
		for k, v := range change {
			c[k] = v
		}
		p, err := device.sign(h, c)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	v := f.verifier(nil)
	check := func(scheme, token string, proofs ...string) string {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://10.0.0.1/v1/invoices?page=2", nil)
		r.Header.Set("Authorization", scheme+" "+token)
		for _, p := range proofs {
			r.Header.Add("DPoP", p)
		}
		_, err := v.VerifyRequest(r)
		return codeOf(err)
	}
	typ := header{Type: "dpop+jwt"}
	private := []byte(`{"kty":"EC","crv":"P-256","x":"` + device.public.X + `","y":"` + device.public.Y + `","d":"AAAA"}`)
	for name, c := range map[string]struct {
		scheme string
		token  string
		proofs []string
		want   string
	}{
		"good":                         {"DPoP", token, []string{good()}, ""},
		"small letters":                {"dpop", token, []string{good()}, ""},
		"another writing of the host":  {"DPoP", token, []string{prove(device, "GET", address("HTTPS://API.example.com:443/v1/invoices"), token, f.now())}, ""},
		"no proof":                     {"DPoP", token, nil, CodeInvalidProof},
		"two proofs":                   {"DPoP", token, []string{good(), good()}, CodeInvalidProof},
		"as a Bearer token":            {"Bearer", token, []string{good()}, CodeInvalidToken},
		"an unbound token as DPoP":     {"DPoP", f.token(nil), []string{good()}, CodeInvalidToken},
		"another key":                  {"DPoP", token, []string{prove(other, "GET", here, token, f.now())}, CodeInvalidProof},
		"another method":               {"DPoP", token, []string{prove(device, "POST", here, token, f.now())}, CodeInvalidProof},
		"another path":                 {"DPoP", token, []string{prove(device, "GET", address("https://api.example.com/v1/users"), token, f.now())}, CodeInvalidProof},
		"another host":                 {"DPoP", token, []string{prove(device, "GET", address("https://10.0.0.1/v1/invoices"), token, f.now())}, CodeInvalidProof},
		"another token":                {"DPoP", token, []string{prove(device, "GET", here, "other", f.now())}, CodeInvalidProof},
		"no token":                     {"DPoP", token, []string{prove(device, "GET", here, "", f.now())}, CodeInvalidProof},
		"too old":                      {"DPoP", token, []string{prove(device, "GET", here, token, f.now().Add(-61*time.Second))}, CodeInvalidProof},
		"too new":                      {"DPoP", token, []string{prove(device, "GET", here, token, f.now().Add(61*time.Second))}, CodeInvalidProof},
		"no ID":                        {"DPoP", token, []string{custom(typ, map[string]any{"jti": ""})}, CodeInvalidProof},
		"a long ID":                    {"DPoP", token, []string{custom(typ, map[string]any{"jti": strings.Repeat("a", 201)})}, CodeInvalidProof},
		"another type":                 {"DPoP", token, []string{custom(header{Type: "JWT"}, nil)}, CodeInvalidProof},
		"a private key":                {"DPoP", token, []string{custom(header{Type: "dpop+jwt", Key: private}, nil)}, CodeInvalidProof},
		"a prime of a private key":     {"DPoP", token, []string{custom(header{Type: "dpop+jwt", Key: bytes.Replace(private, []byte(`"d"`), []byte(`"p"`), 1)}, nil)}, CodeInvalidProof},
		"the token as its own proof":   {"DPoP", token, []string{token}, CodeInvalidProof},
		"a proof for no token at all":  {"DPoP", "", []string{good()}, CodeInvalidToken},
		"two tokens in one header":     {"Bearer", f.token(nil) + ", Bearer x", nil, CodeInvalidToken},
		"a user name and password":     {"Basic", "YTpi", nil, CodeInvalidToken},
		"an unbound token as a bearer": {"Bearer", f.token(nil), nil, ""},
	} {
		if got := check(c.scheme, c.token, c.proofs...); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	once := good()
	if check("DPoP", token, once) != "" || check("DPoP", token, once) != CodeInvalidProof {
		t.Error("a proof works twice")
	}
	if _, err := v.Verify(t.Context(), token); codeOf(err) != CodeInvalidProof {
		t.Errorf("a bound token without its request: %v", err)
	}
	v = f.verifier(func(c *VerifierConfig) { c.RequireDPoP = true })
	if check("Bearer", f.token(nil)) != CodeInvalidToken || check("DPoP", token, good()) != "" {
		t.Error("an unbound token where a bound one is required")
	}
}

func TestTheMiddlewareAnswers(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(func(c *VerifierConfig) { c.Scopes = []string{"invoices:read"} })
	mux := http.NewServeMux()
	mux.Handle(v.MetadataPath(), v.Metadata())
	mux.Handle("/v1/", v.Protect("invoices:read")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := TokenFrom(r.Context())
		if !ok {
			t.Error("the handler has no token")
			return
		}
		_, _ = w.Write([]byte(token.Subject))
	})))
	get := func(path, authorization string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	const metadata = `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"`
	const algs = `algs="ES256 ES384 RS256 PS256 EdDSA"`
	for name, c := range map[string]struct {
		authorization string
		status        int
		challenge     string
		body          string
	}{
		"a good token": {"Bearer " + f.token(nil), 200, "", "user-1"},
		"no token":     {"", 401, `Bearer scope="invoices:read", ` + metadata, `{"error":"missing_token"}`},
		"a bad token":  {"Bearer abc", 401, `Bearer error="invalid_token", scope="invoices:read", ` + metadata, `{"error":"invalid_token"}`},
		"too few scopes": {
			"Bearer " + f.token(map[string]any{"scope": "openid"}), 403, `Bearer error="insufficient_scope", scope="invoices:read", ` + metadata, `{"error":"insufficient_scope"}`,
		},
		"no proof": {
			"DPoP " + f.token(map[string]any{"cnf": map[string]any{"jkt": "a"}}), 401,
			`DPoP ` + algs + `, error="invalid_dpop_proof", scope="invoices:read", ` + metadata, `{"error":"invalid_dpop_proof"}`,
		},
	} {
		w := get("/v1/invoices", c.authorization)
		if w.Code != c.status || w.Header().Get("WWW-Authenticate") != c.challenge || strings.TrimSpace(w.Body.String()) != c.body {
			t.Errorf("%s: %d %q %s", name, w.Code, w.Header().Get("WWW-Authenticate"), w.Body)
		}
	}
	w := get("/.well-known/oauth-protected-resource/v1", "")
	want := `{"resource":"` + api + `","authorization_servers":["` + f.URL + `"],"scopes_supported":["invoices:read"],"bearer_methods_supported":["header"],` +
		`"dpop_signing_alg_values_supported":["ES256","ES384","RS256","PS256","EdDSA"]}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	f.set(func() { f.down = true })
	v = f.verifier(nil)
	down := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+f.token(nil))
	v.Protect()(http.NotFoundHandler()).ServeHTTP(down, r)
	if down.Code != http.StatusServiceUnavailable || down.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("an issuer that is down: %d %v", down.Code, down.Header())
	}
}
