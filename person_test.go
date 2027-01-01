package authzero

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type signInServer struct {
	*fakeIssuer
	front   *httptest.Server
	pushed  url.Values
	revoked []string
	iss     string
	back    url.Values
}

func newSignInServer(t *testing.T) *signInServer {
	s := &signInServer{fakeIssuer: newFakeIssuer(t)}
	s.front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/par":
			_ = r.ParseForm()
			s.set(func() { s.pushed = r.PostForm })
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": "urn:one", "expires_in": 90})
		case "/revoke":
			_ = r.ParseForm()
			s.set(func() { s.revoked = append(s.revoked, r.PostForm.Get("token")) })
		}
	}))
	t.Cleanup(s.front.Close)
	s.iss = s.URL
	s.back = url.Values{"code": {"the-code"}}
	s.set(func() {
		s.metadata["authorization_endpoint"] = s.front.URL + "/authorize?ui=x"
		s.metadata["pushed_authorization_request_endpoint"] = s.front.URL + "/par"
		s.metadata["revocation_endpoint"] = s.front.URL + "/revoke"
	})
	s.answers("first", "refresh-1")
	return s
}

func (s *signInServer) answers(value, refresh string) {
	a := map[string]any{"access_token": value, "token_type": "DPoP", "expires_in": 600, "scope": "a"}
	if refresh != "" {
		a["refresh_token"] = refresh
	}
	s.gives(a)
}

func (s *signInServer) open(address string) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}
	if q := u.Query(); u.Path != "/authorize" || q.Get("ui") != "x" || q.Get("client_id") != clientID || q.Get("request_uri") != "urn:one" || len(q) != 3 {
		return errors.New("the browser was sent to " + address)
	}
	var redirect, state string
	s.set(func() { redirect, state = s.pushed.Get("redirect_uri"), s.pushed.Get("state") })
	go func() {
		visit := func(q url.Values) int {
			r, err := http.Get(redirect + "?" + q.Encode()) //nolint:noctx // a test
			if err != nil {
				return 0
			}
			defer func() { _ = r.Body.Close() }()
			_, _ = io.Copy(io.Discard, r.Body)
			return r.StatusCode
		}
		if got := visit(url.Values{"code": {"from-somebody-else"}, "state": {"wrong"}, "iss": {s.URL}}); got != http.StatusNotFound {
			s.t.Errorf("an answer with another state got %d", got)
		}
		q := url.Values{"state": {state}, "iss": {s.iss}}
		for name, v := range s.back {
			q[name] = v
		}
		visit(q)
	}()
	return nil
}

func (s *signInServer) person(change func(*PersonConfig)) (*Person, error) {
	cfg := PersonConfig{Issuer: s.URL, ClientID: clientID, Resources: []string{api, api + "/other"}, Scopes: []string{"a", "b"}, Open: s.open, Now: s.now}
	if change != nil {
		change(&cfg)
	}
	ctx, cancel := context.WithTimeout(s.t.Context(), 10*time.Second)
	defer cancel()
	return SignIn(ctx, cfg)
}

func TestAPersonSignsIn(t *testing.T) {
	s := newSignInServer(t)
	p, err := s.person(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.pushed; got.Get("client_id") != clientID || got.Get("scope") != "a b" || len(got["resource"]) != 2 || got.Get("code_challenge_method") != "S256" || got.Has("mission_intent") || got.Has("code_verifier") {
		t.Errorf("the pushed request is %v", got)
	}
	if got := s.form; got.Get("code") != "the-code" || hash64([]byte(got.Get("code_verifier"))) != s.pushed.Get("code_challenge") || got.Get("resource") != api || got.Get("redirect_uri") != s.pushed.Get("redirect_uri") || got.Get("client_id") != clientID {
		t.Errorf("the token request is %v", got)
	}
	if s.header.Get("Authorization") != "" {
		t.Error("a public client sent a credential")
	}

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, api+"/x?y=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Authorize(r, api); err != nil || r.Header.Get("Authorization") != "DPoP first" {
		t.Fatalf("%q, %v", r.Header.Get("Authorization"), err)
	}
	h, c := s.read(t, r.Header.Get("DPoP"), p.key)
	if h.Type != "dpop+jwt" || c["htu"] != api+"/x" || c["htm"] != "POST" || c["ath"] != hash64([]byte("first")) {
		t.Errorf("the proof is %v %v", h, c)
	}

	s.answers("second", "refresh-2")
	if got, err := p.Token(t.Context(), api+"/other"); err != nil || got.Value != "second" || s.form.Get("refresh_token") != "refresh-1" || s.form.Get("resource") != api+"/other" {
		t.Fatalf("%q with %v, %v", got.Value, s.form, err)
	}
	s.answers("third", "")
	s.pass(10 * time.Minute)
	if got, err := p.Token(t.Context(), api); err != nil || got.Value != "third" || s.form.Get("refresh_token") != "refresh-2" {
		t.Fatalf("%q with %v, %v", got.Value, s.form, err)
	}
	if _, err := p.Token(t.Context(), "https://elsewhere.example"); err == nil {
		t.Error("a token for a resource that nobody was asked for")
	}
	if err := p.End(t.Context()); err != nil || len(s.revoked) != 1 || s.revoked[0] != "refresh-2" {
		t.Fatalf("%v was revoked, %v", s.revoked, err)
	}
	var refusal *Refusal
	if _, err := p.Token(t.Context(), api); !errors.As(err, &refusal) {
		t.Errorf("after the end: %v", err)
	}
}

func TestAPersonWithAGoal(t *testing.T) {
	s := newSignInServer(t)
	_, err := s.person(func(c *PersonConfig) { c.Goal, c.GoalEnds = "Tidy up", s.now().Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Intent struct {
			Goal      string   `json:"goal"`
			Resources []string `json:"target_resources"`
			Ends      string   `json:"expires_at"`
		} `json:"intent"`
	}
	if err := json.Unmarshal([]byte(s.pushed.Get("mission_intent")), &got); err != nil || got.Intent.Goal != "Tidy up" || len(got.Intent.Resources) != 2 || got.Intent.Ends != s.now().Add(time.Hour).UTC().Format(time.RFC3339) {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestASignInThatFails(t *testing.T) {
	for name, c := range map[string]struct {
		server func(*signInServer)
		config func(*PersonConfig)
		want   string
	}{
		"the person says no":      {server: func(s *signInServer) { s.back = url.Values{"error": {"access_denied"}} }, want: "access_denied"},
		"another issuer":          {server: func(s *signInServer) { s.iss = "https://elsewhere.example" }, want: "another issuer"},
		"no code":                 {server: func(s *signInServer) { s.back = nil }, want: "no code"},
		"a token without a key":   {server: func(s *signInServer) { s.gives(bearer("x")) }, want: "usable token"},
		"no refresh token":        {server: func(s *signInServer) { s.answers("first", "") }, want: "refresh_token"},
		"a goal without an end":   {config: func(c *PersonConfig) { c.Goal = "x" }, want: "end in the future"},
		"no resource":             {config: func(c *PersonConfig) { c.Resources = nil }, want: "resource"},
		"no client":               {config: func(c *PersonConfig) { c.ClientID = "" }, want: "client ID"},
		"a browser that is stuck": {config: func(c *PersonConfig) { c.Open = func(string) error { return errors.New("stuck") } }, want: "stuck"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSignInServer(t)
			if c.server != nil {
				c.server(s)
			}
			if _, err := s.person(c.config); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v, want %q", err, c.want)
			}
		})
	}
}

func TestAnAccessThatWasTakenAwayIsNotAskedForAgain(t *testing.T) {
	s := newSignInServer(t)
	p, err := s.person(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.pass(time.Hour)
	s.set(func() { s.answer, s.status = map[string]any{"error": "invalid_grant"}, http.StatusBadRequest })
	before := s.count("/token")
	for range 3 {
		if _, err := p.Token(t.Context(), api); err == nil {
			t.Fatal("a token after the end")
		}
	}
	if got := s.count("/token") - before; got != 1 {
		t.Errorf("asked %d times", got)
	}
}
