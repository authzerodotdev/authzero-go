package authzero

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	callbackPath = "/callback"
	signInPage   = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AuthZero</title><style>body{font:16px/1.5 ui-monospace,monospace;margin:20vh auto;max-width:34em;padding:0 1.5em;background:#14120f;color:#f4efe6}</style><p>%s`
	signedIn     = "You are signed in. You can close this page and go back to your program."
	notSignedIn  = "You are not signed in. Your program tells you why."
)

type PersonConfig struct {
	Issuer     string
	ClientID   string
	Resources  []string
	Scopes     []string
	Goal       string
	GoalEnds   time.Time
	Open       func(address string) error
	HTTPClient *http.Client
	Now        func() time.Time
}

type Person struct {
	cfg     PersonConfig
	issuer  *issuer
	key     *signingKey
	gate    gate
	refresh string
	tokens  map[string]AccessToken
}

func SignIn(ctx context.Context, cfg PersonConfig) (*Person, error) {
	i, err := newIssuer(cfg.Issuer, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.ClientID == "" || cfg.Open == nil:
		return nil, errors.New("authzero: a sign-in needs a client ID and a way to open the browser")
	case len(cfg.Resources) == 0:
		return nil, errors.New("authzero: a sign-in needs a resource")
	case cfg.Goal != "" && !i.now().Before(cfg.GoalEnds):
		return nil, errors.New("authzero: a goal needs an end in the future")
	}
	p := &Person{cfg: cfg, issuer: i, gate: newGate(), tokens: map[string]AccessToken{}}
	if p.key, err = freshKey(); err != nil {
		return nil, err
	}
	if err := p.signIn(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

type returned struct {
	code string
	err  error
}

func (p *Person) signIn(ctx context.Context) error {
	pushed, err := p.issuer.endpoint(ctx, "pushed authorization request endpoint", func(m serverMetadata) string { return m.Pushed })
	if err != nil {
		return err
	}
	authorize, err := p.issuer.endpoint(ctx, "authorization endpoint", func(m serverMetadata) string { return m.Authorize })
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("authzero: no port for the sign-in: %w", err)
	}
	host, state, verifier := listener.Addr().String(), rand.Text(), rand.Text()+rand.Text()
	back := make(chan returned, 1)
	server := &http.Server{Handler: p.callback(host, state, back), ReadHeaderTimeout: requestTimeout}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	defer func() {
		closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if server.Shutdown(closing) != nil {
			_ = server.Close()
		}
		<-done
	}()

	redirect := "http://" + host + callbackPath
	form := url.Values{
		"response_type": {"code"}, "redirect_uri": {redirect}, "state": {state}, "resource": p.cfg.Resources,
		"code_challenge": {hash64([]byte(verifier))}, "code_challenge_method": {"S256"},
	}
	if len(p.cfg.Scopes) > 0 {
		form.Set("scope", strings.Join(p.cfg.Scopes, " "))
	}
	if p.cfg.Goal != "" {
		intent, err := json.Marshal(map[string]any{"intent": map[string]any{
			"goal": p.cfg.Goal, "target_resources": p.cfg.Resources, "expires_at": p.cfg.GoalEnds.UTC().Format(time.RFC3339),
		}})
		if err != nil {
			return err
		}
		form.Set("mission_intent", string(intent))
	}
	a, err := post(ctx, p.issuer, Credential{}, p.cfg.ClientID, pushed, form, nil)
	if err != nil {
		return err
	}
	var in struct {
		Request string `json:"request_uri"`
	}
	if a.status != http.StatusCreated {
		return problemOf(a)
	}
	if json.Unmarshal(a.body, &in) != nil || in.Request == "" {
		return errors.New("authzero: the request was pushed, and the answer has no address for it")
	}
	to, err := url.Parse(authorize)
	if err != nil {
		return err
	}
	query := to.Query()
	query.Set("client_id", p.cfg.ClientID)
	query.Set("request_uri", in.Request)
	to.RawQuery = query.Encode()
	if err := p.cfg.Open(to.String()); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r := <-back:
		if r.err != nil {
			return r.err
		}
		p.refresh = ""
		_, err := p.ask(ctx, p.cfg.Resources[0], url.Values{"grant_type": {"authorization_code"}, "code": {r.code}, "redirect_uri": {redirect}, "code_verifier": {verifier}})
		if err == nil && p.refresh == "" && len(p.cfg.Resources) > 1 {
			return errors.New("authzero: the client needs the grant refresh_token for more than one resource")
		}
		return err
	}
}

func (p *Person) callback(host, state string, back chan<- returned) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.Host != host || r.URL.Path != callbackPath || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.NotFound(w, r)
			return
		}
		out := returned{code: q.Get("code")}
		switch {
		case q.Get("iss") != p.issuer.name:
			out = returned{err: errors.New("authzero: the answer came from another issuer")}
		case q.Get("error") != "":
			out = returned{err: &Problem{Status: http.StatusForbidden, Code: q.Get("error"), Detail: q.Get("error_description")}}
		case out.code == "":
			out = returned{err: errors.New("authzero: the answer has no code")}
		}
		said := signedIn
		if out.err != nil {
			said = notSignedIn
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = fmt.Fprintf(w, signInPage, said)
		select {
		case back <- out:
		default:
		}
	})
}

func (p *Person) ask(ctx context.Context, resource string, form url.Values) (AccessToken, error) {
	address, err := p.issuer.endpoint(ctx, "token endpoint", func(m serverMetadata) string { return m.Token })
	if err != nil {
		return AccessToken{}, err
	}
	form.Set("resource", resource)
	now := p.issuer.now()
	a, err := post(ctx, p.issuer, Credential{}, p.cfg.ClientID, address, form, func(r *http.Request) error { return p.prove(r, "") })
	if err != nil {
		return AccessToken{}, err
	}
	if a.status != http.StatusOK {
		problem := problemOf(a)
		if problem.Code == "invalid_grant" {
			p.refresh = ""
		}
		return AccessToken{}, problem
	}
	t, refresh, err := tokenOf(a, schemeDPoP, now)
	if err != nil {
		return AccessToken{}, err
	}
	p.refresh, p.tokens[resource] = cmp.Or(refresh, p.refresh), t
	return t, nil
}

func (p *Person) prove(r *http.Request, token string) error {
	proof, err := p.key.proof(r.Method, r.URL, token, p.issuer.now())
	if err == nil {
		r.Header.Set("DPoP", proof)
	}
	return err
}

func (p *Person) Token(ctx context.Context, resource string) (AccessToken, error) {
	if !slices.Contains(p.cfg.Resources, resource) {
		return AccessToken{}, fmt.Errorf("authzero: the person was not asked for %s", resource)
	}
	if err := p.gate.enter(ctx); err != nil {
		return AccessToken{}, err
	}
	defer p.gate.leave()
	now := p.issuer.now()
	if t, ok := p.tokens[resource]; ok && now.Before(t.until) {
		return t, nil
	}
	if p.refresh == "" {
		return AccessToken{}, refuse(CodeInvalidToken, "the access of the person has ended")
	}
	return p.ask(context.WithoutCancel(ctx), resource, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {p.refresh}})
}

func (p *Person) Authorize(r *http.Request, resource string) error {
	t, err := p.Token(r.Context(), resource)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", t.Type+" "+t.Value)
	return p.prove(r, t.Value)
}

func (p *Person) End(ctx context.Context) error {
	if err := p.gate.enter(ctx); err != nil {
		return err
	}
	defer p.gate.leave()
	address, err := p.issuer.endpoint(ctx, "revocation endpoint", func(m serverMetadata) string { return m.Revocation })
	if err != nil {
		return err
	}
	left := []string{p.refresh}
	if p.refresh == "" {
		left = left[:0]
		for _, t := range p.tokens {
			left = append(left, t.Value)
		}
	}
	for _, token := range left {
		a, err := post(ctx, p.issuer, Credential{}, p.cfg.ClientID, address, url.Values{"token": {token}}, nil)
		if err != nil {
			return err
		}
		if a.status != http.StatusOK {
			return problemOf(a)
		}
	}
	p.refresh = ""
	clear(p.tokens)
	return nil
}
