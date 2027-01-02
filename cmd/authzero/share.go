package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/authzerodotdev/authzero-go"
	"github.com/authzerodotdev/authzero-go/internal/tunnel"
)

const (
	shareResource = "/computers"
	shareScope    = "share"
	sessionHeader = "AuthZero-Session"
	clientHeader  = "AuthZero-Client"
	maxKey        = 16 << 10
	connectLimit  = 30 * time.Second
	beforeEnd     = 50 * time.Second
	firstPause    = time.Second
	longestPause  = time.Minute
	steady        = time.Minute
	silence       = 30 * time.Second
	unanswered    = 15 * time.Second
)

var (
	routeName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	toolName  = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,128}$`)

	errTaken = errors.New("another computer shares this now, so this one has stopped")
	errEnded = errors.New("the access of this program has ended; start it again to sign in")
)

type notebook struct {
	mu sync.Mutex
	to io.Writer
}

func (n *notebook) say(format string, args ...any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, _ = fmt.Fprintf(n.to, format+"\n", args...)
}

func (n *notebook) call(tool, client string) {
	n.say("%s  %s for %s", time.Now().Format(time.TimeOnly), plain(tool), plain(client)) //nolint:forbidigo // the command has no other clock
}

func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100]) + "…"
	}
	return s
}

type sharing struct {
	route, to    string
	only         []string
	network      bool
	key          string
	program      []string
	project      project
	quiet        bool
	transport    *http.Transport
	notes        *notebook
	errors       io.Writer
	projectFile  string
	keyFile      string
	keyVariable  string
	onlyTogether string
}

func shareCommand(args []string, notes io.Writer) int {
	s := &sharing{notes: &notebook{to: notes}, errors: notes}
	if code, err := s.read(args); code != 0 {
		if err != nil {
			s.notes.say("authzero share: %v", err)
		} else {
			_, _ = fmt.Fprint(notes, usage)
		}
		return code
	}
	if err := s.run(); err != nil {
		s.notes.say("authzero share: %s", strings.TrimPrefix(err.Error(), "authzero: "))
		return failed
	}
	return 0
}

func (s *sharing) read(args []string) (int, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return wrongUse, nil
	}
	s.route = args[0]
	flags := flag.NewFlagSet("share", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&s.to, "to", "", "")
	flags.StringVar(&s.projectFile, "project", "", "")
	flags.StringVar(&s.project.Application, "application", "", "")
	flags.StringVar(&s.project.Client, "client", "", "")
	flags.StringVar(&s.onlyTogether, "only", "", "")
	flags.StringVar(&s.keyVariable, "key-env", "", "")
	flags.StringVar(&s.keyFile, "key-file", "", "")
	flags.BoolVar(&s.network, "allow-network", false, "")
	flags.BoolVar(&s.quiet, "no-browser", false, "")
	if err := flags.Parse(args[1:]); err != nil {
		return wrongUse, nil //nolint:nilerr // the usage says it
	}
	if s.program = flags.Args(); (s.to == "") == (len(s.program) == 0) {
		return wrongUse, nil
	}
	if !routeName.MatchString(s.route) {
		return wrongUse, fmt.Errorf("%q is not the key of a route", plain(s.route))
	}
	for _, name := range strings.FieldsFunc(s.onlyTogether, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !toolName.MatchString(name) {
			return wrongUse, fmt.Errorf("--only: %q is not the name of a tool", plain(name))
		}
		s.only = append(s.only, name)
	}
	if s.to != "" {
		if err := s.leads(); err != nil {
			return wrongUse, err
		}
	}
	if err := s.readKey(); err != nil {
		return wrongUse, err
	}
	if err := s.knows(); err != nil {
		return wrongUse, err
	}
	var err error
	if s.transport, err = transportFor(os.Getenv("AUTHZERO_CA_FILE")); err != nil {
		return wrongUse, err
	}
	return 0, nil
}

func (s *sharing) leads() error {
	u, err := url.Parse(s.to)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("--to needs the address of an MCP server, such as http://127.0.0.1:27123/mcp/")
	}
	ip := net.ParseIP(u.Hostname())
	if !s.network && !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s is not this computer. If you mean it, add --allow-network", u.Hostname())
	}
	return nil
}

func (s *sharing) readKey() error {
	switch {
	case s.keyVariable != "" && s.keyFile != "":
		return errors.New("use --key-env or --key-file, not both")
	case len(s.program) > 0 && (s.keyVariable != "" || s.keyFile != ""):
		return errors.New("a program gets its keys from its own environment, so --key-env and --key-file are only for --to")
	case s.keyVariable != "":
		if s.key = strings.TrimSpace(os.Getenv(s.keyVariable)); s.key == "" {
			return fmt.Errorf("the variable %s is empty", plain(s.keyVariable))
		}
	case s.keyFile != "":
		f, err := os.Open(s.keyFile)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		raw, err := io.ReadAll(io.LimitReader(f, maxKey))
		if err != nil {
			return err
		}
		if s.key = strings.TrimSpace(string(raw)); s.key == "" {
			return fmt.Errorf("the file %s is empty", plain(s.keyFile))
		}
	}
	if strings.ContainsFunc(s.key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("the key has a space or another character that a key cannot have")
	}
	return nil
}

func (s *sharing) knows() error {
	given := s.project
	if given.Application != "" && given.Client != "" && s.projectFile == "" {
		return nil
	}
	file := s.projectFile
	if file == "" {
		file = defaultProject
	}
	p, err := readNames(file)
	if err != nil {
		if s.projectFile == "" && errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("say which application and client with --application and --client, or in %s", defaultProject)
		}
		return err
	}
	if given.Application != "" {
		p.Application = given.Application
	}
	if given.Client != "" {
		p.Client = given.Client
	}
	s.project = p
	return nil
}

func (s *sharing) run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	application := strings.TrimSuffix(s.project.Application, "/")
	person, err := authzero.SignIn(ctx, authzero.PersonConfig{
		Issuer: s.project.Application, ClientID: s.project.Client, Resources: []string{application + shareResource}, Scopes: []string{shareScope},
		HTTPClient: &http.Client{Transport: s.transport, Timeout: endLimit},
		Open: func(address string) error {
			s.notes.say("Sign in at %s:\n  %s", s.project.Application, address)
			if !s.quiet {
				_ = browser(address)
			}
			return nil
		},
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer func() {
		ending, cancel := context.WithTimeout(context.Background(), endLimit)
		defer cancel()
		if err := person.End(ending); err != nil {
			s.notes.say("authzero share: the access could not be taken back and ends by itself within minutes: %v", err)
		}
	}()
	answers, finish := s.answers()
	defer finish()
	l := &lines{sharing: s, person: person, resource: application + shareResource, handler: &guard{only: s.only, to: answers, notes: s.notes}, transport: overHTTP1(s.transport)}
	return l.keep(ctx)
}

func (s *sharing) answers() (http.Handler, func()) {
	if len(s.program) > 0 {
		b := &bridge{command: s.program, errors: s.errors, notes: s.notes}
		return b, b.close
	}
	return forwarder(s), func() {}
}

func (s *sharing) name() string {
	if len(s.program) > 0 {
		return plain(s.program[0])
	}
	return s.to
}

func overHTTP1(t *http.Transport) *http.Transport {
	out := t.Clone()
	out.ForceAttemptHTTP2, out.Protocols = false, new(http.Protocols)
	out.Protocols.SetHTTP1(true)
	if out.TLSClientConfig != nil {
		out.TLSClientConfig.NextProtos = nil
	}
	return out
}

type person interface {
	Token(ctx context.Context, resource string) (authzero.AccessToken, error)
	Authorize(r *http.Request, resource string) error
}

type lines struct {
	*sharing
	person    person
	resource  string
	handler   http.Handler
	transport http.RoundTripper
	session   string
}

type oneLine struct {
	sock   *tunnel.Conn
	server *http.Server
	until  time.Time
	done   chan struct{}
}

func (l *lines) keep(ctx context.Context) error {
	pause, told := firstPause, false
	var now *oneLine
	defer func() { now.leave() }()
	for {
		next, err := l.connect(ctx)
		if ctx.Err() != nil {
			next.leave()
			return nil
		}
		if err != nil {
			if final(err) {
				return err
			}
			if !told {
				l.notes.say("Not connected: %v. Trying again.", err)
				told = true
			}
			if now.over() || now == nil {
				if !wait(ctx, pause+rand.N(pause)) { //nolint:gosec // only spreads the attempts
					return nil
				}
				pause = min(2*pause, longestPause)
				continue
			}
			if !wait(ctx, firstPause*5) {
				return nil
			}
			continue
		}
		if now == nil || told {
			l.notes.say("Connected. While this runs, agents that work for you reach %s as %q. Ctrl+C stops it.", l.name(), l.route)
		}
		if now != nil {
			go now.retire() //nolint:gosec // calls that still run end in their own time
		}
		now, told = next, false
		connected := time.Now() //nolint:forbidigo // the command has no other clock
		renew := time.NewTimer(time.Until(now.until))
		select {
		case <-ctx.Done():
			renew.Stop()
			return nil
		case <-renew.C:
		case <-now.done:
			renew.Stop()
			switch code, _ := now.sock.Ended(); code {
			case tunnel.Replaced:
				return errTaken
			case tunnel.AccessEnded:
				return errEnded
			}
			if time.Since(connected) > steady {
				pause = firstPause
			}
			if !wait(ctx, rand.N(pause)) { //nolint:gosec // only spreads the attempts
				return nil
			}
			pause = min(2*pause, longestPause)
		}
	}
}

func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type refusedError struct {
	code, says string
	status     int
}

func (e *refusedError) Error() string { return strings.TrimSpace(e.code + ": " + e.says) }

func final(err error) bool {
	var refused *refusedError
	var problem *authzero.Problem
	var refusal *authzero.Refusal
	switch {
	case errors.Is(err, errTaken), errors.Is(err, errEnded), errors.As(err, &refusal):
		return true
	case errors.As(err, &refused):
		return refused.status < http.StatusInternalServerError && refused.status != http.StatusTooManyRequests && refused.status != http.StatusRequestTimeout
	case errors.As(err, &problem):
		return problem.Code == "invalid_grant" || problem.Code == "invalid_client" || problem.Code == "unauthorized_client"
	}
	return false
}

func (l *lines) connect(ctx context.Context) (*oneLine, error) {
	ctx, cancel := context.WithTimeout(ctx, connectLimit)
	defer cancel()
	token, err := l.person.Token(ctx, l.resource)
	if err != nil {
		if final(err) {
			return nil, errEnded
		}
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, l.resource+"/"+l.route, nil)
	if err != nil {
		return nil, err
	}
	if err := l.person.Authorize(r, l.resource); err != nil {
		return nil, err
	}
	key := tunnel.Key()
	for name, value := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": key} {
		r.Header.Set(name, value)
	}
	if l.session != "" {
		r.Header.Set(sessionHeader, l.session)
	}
	a, err := l.transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if a.StatusCode != http.StatusSwitchingProtocols {
		defer func() { _ = a.Body.Close() }()
		return nil, refusedBy(a)
	}
	both, ok := a.Body.(io.ReadWriteCloser)
	if !ok || !tunnel.Opened(a.Header, key) {
		_ = a.Body.Close()
		return nil, errors.New("the answer is not one of AuthZero")
	}
	l.session = a.Header.Get(sessionHeader)
	return l.serve(tunnel.New(both, nil, true), token.ExpiresAt.Add(-beforeEnd)), nil
}

func refusedBy(a *http.Response) error {
	out := &refusedError{status: a.StatusCode}
	var said struct {
		Error string `json:"error"`
		Says  string `json:"error_description"`
	}
	raw, _ := io.ReadAll(io.LimitReader(a.Body, maxProject))
	if json.Unmarshal(raw, &said) == nil {
		out.code, out.says = plain(said.Error), plain(said.Says)
	}
	switch out.code {
	case "replaced":
		return errTaken
	case "":
		out.code = fmt.Sprintf("status %d", a.StatusCode)
	}
	return out
}

type onlyOne struct {
	conn   net.Conn
	given  chan struct{}
	closed chan struct{}
	once   sync.Once
}

func (o *onlyOne) Accept() (net.Conn, error) {
	select {
	case o.given <- struct{}{}:
		return o.conn, nil
	default:
		<-o.closed
		return nil, net.ErrClosed
	}
}

func (o *onlyOne) Close() error   { o.once.Do(func() { close(o.closed) }); return nil }
func (o *onlyOne) Addr() net.Addr { return o.conn.LocalAddr() }

func (l *lines) serve(sock *tunnel.Conn, until time.Time) *oneLine {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	out := &oneLine{sock: sock, until: until, done: make(chan struct{}), server: &http.Server{
		Handler: l.handler, Protocols: protocols, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: connectLimit,
		HTTP2: &http.HTTP2Config{SendPingTimeout: silence, PingTimeout: unanswered}, ErrorLog: quietLog,
	}}
	go func() {
		_ = out.server.Serve(&onlyOne{conn: sock, given: make(chan struct{}, 1), closed: make(chan struct{})})
	}()
	go func() { <-sock.Done(); close(out.done) }()
	return out
}

func (o *oneLine) over() bool {
	if o == nil {
		return true
	}
	select {
	case <-o.done:
		return true
	default:
		return false
	}
}

func (o *oneLine) retire() {
	ending, cancel := context.WithTimeout(context.Background(), beforeEnd)
	defer cancel()
	_ = o.server.Shutdown(ending)
	_ = o.server.Close()
	_ = o.sock.Close()
}

func (o *oneLine) leave() {
	if o == nil {
		return
	}
	_ = o.sock.CloseWith(tunnel.GoingAway, "")
	_ = o.server.Close()
}
