package authzero

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type sentByServer struct {
	Name    string            `json:"name"`
	Keys    []string          `json:"keys"`
	KeySet  string            `json:"key_set"`
	Now     int64             `json:"now"`
	Times   int               `json:"times"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Want    string            `json:"want"`
}

type realServer struct {
	Address     string `json:"address"`
	Certificate string `json:"certificate"`
	Issuer      string `json:"issuer"`
	Audience    string `json:"audience"`
	Strict      string `json:"strict_audience"`
	Opaque      string `json:"opaque_audience"`
	Reader      struct {
		ClientID string `json:"client_id"`
		Value    string `json:"client_secret"`
	} `json:"reader"`
	Secret struct {
		ClientID string `json:"client_id"`
		Value    string `json:"client_secret"`
	} `json:"with_secret"`
	Key struct {
		ClientID string `json:"client_id"`
		Value    string `json:"private_key"`
	} `json:"with_key"`
	Console struct {
		Issuer      string `json:"issuer"`
		ClientID    string `json:"client_id"`
		Value       string `json:"private_key"`
		Application string `json:"application"`
	} `json:"console"`
	Allowed    Question       `json:"allowed"`
	Denied     Question       `json:"denied"`
	OpenAPI    string         `json:"openapi"`
	Deliveries []sentByServer `json:"deliveries"`
}

type counted struct {
	next           http.RoundTripper
	introspections int
}

func (c *counted) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/introspect") {
		c.introspections++
	}
	return c.next.RoundTrip(r)
}

func fromFile(t *testing.T, variable string, out any) {
	t.Helper()
	name := os.Getenv(variable)
	if name == "" {
		t.Skip(variable + " is not set")
	}
	raw, err := os.ReadFile(name) //nolint:gosec // the test that starts this one names the file
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

func verifyAll(t *testing.T, client *http.Client, all []sentByServer) {
	t.Helper()
	if len(all) == 0 {
		t.Fatal("there are no deliveries")
	}
	for _, d := range all {
		w, err := NewWebhooks(WebhooksConfig{Keys: d.Keys, KeySet: d.KeySet, HTTPClient: client, Now: func() time.Time { return time.Unix(d.Now, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		for k, v := range d.Headers {
			h.Set(k, v)
		}
		for range d.Times - 1 {
			if err := w.Verify(t.Context(), h, []byte(d.Body)); err != nil {
				t.Errorf("%s, before the last time: %v", d.Name, err)
			}
		}
		if got := codeOf(w.Verify(t.Context(), h, []byte(d.Body))); got != d.Want {
			t.Errorf("%s: %q, want %q", d.Name, got, d.Want)
		}
	}
}

func TestDeliveriesOfAServer(t *testing.T) {
	var all []sentByServer
	fromFile(t, "AUTHZERO_TEST_DELIVERIES", &all)
	verifyAll(t, nil, all)
}

func TestARealServer(t *testing.T) {
	var s realServer
	fromFile(t, "AUTHZERO_TEST_SERVER", &s)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.Certificate)) {
		t.Fatal("there is no certificate")
	}
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, s.Address)
		},
	}}
	key, err := PrivateKey([]byte(s.Key.Value))
	if err != nil {
		t.Fatal(err)
	}
	withSecret := ServiceConfig{Issuer: s.Issuer, ClientID: s.Secret.ClientID, Credential: ClientSecret(s.Secret.Value), Resource: s.Audience, Scopes: []string{"invoices:read"}, HTTPClient: client}
	withKey := withSecret
	withKey.ClientID, withKey.Credential = s.Key.ClientID, key
	bound := withKey
	bound.DPoP, bound.Resource = true, s.Strict

	call := func(t *testing.T, cfg ServiceConfig, strict bool, scope string) (int, *Token) {
		t.Helper()
		service, err := NewService(cfg)
		if err != nil {
			t.Fatal(err)
		}
		v, err := NewVerifier(VerifierConfig{Issuer: s.Issuer, Audience: cfg.Resource, RequireDPoP: strict, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		var got *Token
		h := v.Protect(scope)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got, _ = TokenFrom(r.Context()) }))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.Resource+"/invoices?page=2", nil)
		if err := service.Authorize(r); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, got
	}

	t.Run("tokens", func(t *testing.T) {
		for name, c := range map[string]struct {
			cfg    ServiceConfig
			strict bool
			scope  string
			status int
		}{
			"with a secret": {withSecret, false, "invoices:read", 200}, "with a key": {withKey, false, "invoices:read", 200}, "bound": {bound, true, "invoices:read", 200},
			"without the scope": {withSecret, false, "invoices:write", 403},
		} {
			status, token := call(t, c.cfg, c.strict, c.scope)
			if status != c.status || (status == 200) != (token != nil) || token != nil && (token.ClientID != c.cfg.ClientID || !token.Has("invoices:read") || (token.KeyThumbprint != "") != c.strict) {
				t.Errorf("%s: %d %+v", name, status, token)
			}
		}
		wrong := withSecret
		wrong.Credential = ClientSecret("wrong")
		service, err := NewService(wrong)
		if err != nil {
			t.Fatal(err)
		}
		var p *Problem
		if _, err := service.Token(t.Context()); !errors.As(err, &p) || p.Status != 401 || p.Code != "invalid_client" {
			t.Errorf("a wrong secret: %v", err)
		}
	})

	t.Run("opaque tokens", func(t *testing.T) {
		cfg := withSecret
		cfg.Resource = s.Opaque
		service, err := NewService(cfg)
		if err != nil {
			t.Fatal(err)
		}
		given, err := service.Token(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		token := given.Value
		if strings.Contains(token, ".") {
			t.Error("the token can be read")
		}
		asked := &counted{next: client.Transport}
		reader := VerifierConfig{Issuer: s.Issuer, Audience: s.Opaque, ClientID: s.Reader.ClientID, Credential: ClientSecret(s.Reader.Value), HTTPClient: &http.Client{Transport: asked}}
		v, err := NewVerifier(reader)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if got, err := v.Verify(t.Context(), token, "invoices:read"); err != nil || got.ClientID != s.Secret.ClientID {
				t.Fatalf("%+v %v", got, err)
			}
		}
		if asked.introspections != 1 {
			t.Errorf("the token was introspected %d times", asked.introspections)
		}
		if _, err := v.Verify(t.Context(), token+"x"); codeOf(err) != CodeInvalidToken {
			t.Errorf("another token: %v", err)
		}
		reader.ClientID, reader.Credential = "", Credential{}
		if v, err = NewVerifier(reader); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(t.Context(), token); codeOf(err) != CodeInvalidToken {
			t.Errorf("without a credential: %v", err)
		}
	})

	t.Run("decisions", func(t *testing.T) {
		cfg := withSecret
		cfg.Resource, cfg.Scopes = "", nil
		d, err := NewDecisions(cfg)
		if err != nil {
			t.Fatal(err)
		}
		yes, err := d.Evaluate(t.Context(), s.Allowed)
		if err != nil || !yes.Allowed {
			t.Errorf("%+v %v", yes, err)
		}
		no, err := d.Evaluate(t.Context(), s.Denied)
		if err != nil || no.Allowed {
			t.Errorf("%+v %v", no, err)
		}
		all, err := d.EvaluateAll(t.Context(), []Question{s.Denied, s.Allowed})
		if err != nil || len(all) != 2 || all[0].Allowed || !all[1].Allowed {
			t.Errorf("%+v %v", all, err)
		}
		if _, err := d.Evaluate(t.Context(), Question{}); err == nil {
			t.Error("a question without anything is answered")
		}
	})

	t.Run("management", func(t *testing.T) {
		key, err := PrivateKey([]byte(s.Console.Value))
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewManagement(ServiceConfig{Issuer: s.Console.Issuer, ClientID: s.Console.ClientID, Credential: key, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		var made, read struct{ ID, Name string }
		path := "/applications/" + s.Console.Application + "/tenants"
		if err := m.Do(t.Context(), http.MethodPost, path, map[string]string{"name": "from-the-go-sdk"}, &made); err != nil || made.ID == "" {
			t.Fatalf("%+v %v", made, err)
		}
		if err := m.Do(t.Context(), http.MethodGet, path+"/"+made.ID, nil, &read); err != nil || read != made {
			t.Errorf("%+v %v", read, err)
		}
		if err := m.Do(t.Context(), http.MethodDelete, path+"/"+made.ID, nil, nil); err != nil {
			t.Error(err)
		}
		var p *Problem
		if err := m.Do(t.Context(), http.MethodGet, path+"/"+made.ID, nil, &read); !errors.As(err, &p) || p.Status != 404 || p.Code != "tenant_not_found" || strings.Contains(err.Error(), "unknown") {
			t.Errorf("%v", err)
		}
	})

	t.Run("MCP servers", func(t *testing.T) {
		key, err := PrivateKey([]byte(s.Console.Value))
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewManagement(ServiceConfig{Issuer: s.Console.Issuer, ClientID: s.Console.ClientID, Credential: key, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		ctx, servers := t.Context(), m.MCPServers(s.Console.Application)
		wants := func(name string, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		wants("route", m.Do(ctx, http.MethodPost, "/applications/"+s.Console.Application+"/relay/routes", map[string]any{"key": "go-orders", "server": "https://orders.example", "token": map[string]any{"api": s.Audience, "scopes": []string{"invoices:read"}}}, nil))
		api, err := servers.DescribeAPI(ctx, "go-orders", []byte(s.OpenAPI))
		wants("describe", err)
		if len(api.Operations) != 1 || api.Operations[0].Tool != "get_order" {
			t.Errorf("%+v", api)
		}
		made, err := servers.Create(ctx, NewMCPServer{Key: "go-support", Name: "Support", Plans: []MCPPlanUse{{Route: "go-orders", Operations: []string{"getOrder"}}}})
		wants("create", err)
		if made.URL != s.Issuer+"/mcp/go-support" || len(made.Plans) != 1 || made.Plans[0].Route != "go-orders" {
			t.Errorf("%+v", made)
		}
		source, err := servers.Draft(ctx, "go-orders", "getOrder")
		wants("draft", err)
		if check, err := servers.Check(ctx, "go-orders", source); err != nil || len(check.Problems) != 0 || len(check.Definition) == 0 {
			t.Errorf("%+v %v", check, err)
		}
		for i, says := range []string{"One order with its state.", "One order with its state. Use it when the number is known.", "One order with its state. Use it when the number is known."} {
			var tool map[string]any
			wants("source", json.Unmarshal(source, &tool))
			tool["says"] = says
			next, err := json.Marshal(tool)
			wants("source", err)
			got, err := servers.Publish(ctx, "go-support", "go-orders", next)
			wants("publish", err)
			if want := min(i+1, 2); got.PublishedVersion != want || got.LatestVersion != want || got.Says != says {
				t.Errorf("%d: %+v", i, got)
			}
		}
		if raw, err := servers.Version(ctx, "go-support", "get_order", 1); err != nil || !strings.Contains(string(raw), "getOrder") {
			t.Errorf("%s %v", raw, err)
		}
		var p *Problem
		if _, err := servers.Publish(ctx, "go-support", "go-orders", json.RawMessage(`{"name":"get_order"}`)); !errors.As(err, &p) || p.Code != "invalid_tool" || !strings.Contains(err.Error(), "/language: ") {
			t.Errorf("%v", err)
		}
		if _, err := servers.Publish(ctx, "go-support", "go-orders", json.RawMessage(`{}`)); err == nil {
			t.Error("a tool without a name")
		}
		wants("allow", servers.Allow(ctx, "go-support", "go-orders", "read"))
		paused := true
		changed, err := servers.Change(ctx, "go-support", MCPServerChanges{Paused: &paused, Plans: &[]MCPPlanUse{}})
		wants("change", err)
		if !changed.Paused || len(changed.Plans) != 0 || changed.Name != "Support" || len(changed.Routes) != 1 || changed.Tools[0].State != "open" {
			t.Errorf("%+v", changed)
		}
		if plans, err := servers.Plans(ctx, "go-support"); err != nil || len(plans) != 0 {
			t.Errorf("%+v %v", plans, err)
		}
		if err := servers.ForgetPlan(ctx, "go-support", "a/b"); !errors.As(err, &p) || p.Code != "mcp_plan_not_found" {
			t.Errorf("%v", err)
		}
		wants("disallow", servers.Disallow(ctx, "go-support", "go-orders"))
		wants("unpublish", servers.Unpublish(ctx, "go-support", "get_order"))
		wants("delete the tool", servers.DeleteTool(ctx, "go-support", "get_order"))
		if got, err := servers.Get(ctx, "go-support"); err != nil || len(got.Tools) != 0 {
			t.Errorf("%+v %v", got, err)
		}
		wants("delete", servers.Delete(ctx, "go-support"))
		if all, err := servers.List(ctx); err != nil || len(all) != 0 {
			t.Errorf("%+v %v", all, err)
		}
	})

	t.Run("webhooks", func(t *testing.T) { verifyAll(t, client, s.Deliveries) })
}
