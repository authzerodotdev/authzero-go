package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authzerodotdev/authzero-go"
	"github.com/authzerodotdev/authzero-go/internal/tunnel"
)

type safe struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safe) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safe) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestWhatShareDoesNotTake(t *testing.T) {
	dir := t.TempDir()
	empty, good := filepath.Join(dir, "empty"), filepath.Join(dir, "good")
	if err := errors.Join(os.WriteFile(empty, nil, 0o600), os.WriteFile(good, []byte("key\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("WITH_SPACE", "a b")
	t.Setenv("LOCAL_KEY", " key ")
	who := []string{"--application", "https://a.example", "--client", "c"}
	const here = "http://127.0.0.1:27123/mcp/"
	for name, c := range map[string]struct {
		args []string
		want string
		key  string
	}{
		"good":                       {append([]string{"notes", "--to", here}, who...), "", ""},
		"a key from the environment": {append([]string{"notes", "--to", here, "--key-env", "LOCAL_KEY"}, who...), "", "key"},
		"a key from a file":          {append([]string{"notes", "--to", here, "--key-file", good}, who...), "", "key"},
		"this computer by name":      {append([]string{"notes", "--to", "http://localhost:1/"}, who...), "", ""},
		"this computer over IPv6":    {append([]string{"notes", "--to", "http://[::1]:1/"}, who...), "", ""},
		"a program":                  {append(append([]string{"notes"}, who...), "--", "sh"), "", ""},
		"the network, said":          {append([]string{"notes", "--to", "http://192.0.2.7/", "--allow-network"}, who...), "", ""},
		"nothing":                    {nil, "usage", ""},
		"no route":                   {append([]string{"--to", here}, who...), "usage", ""},
		"no server":                  {append([]string{"notes"}, who...), "usage", ""},
		"a server and a program":     {append(append([]string{"notes", "--to", here}, who...), "--", "sh"), "usage", ""},
		"a strange route":            {append([]string{"../x", "--to", here}, who...), "not the key of a route", ""},
		"the network":                {append([]string{"notes", "--to", "http://192.0.2.7/"}, who...), "--allow-network", ""},
		"a name of the internet":     {append([]string{"notes", "--to", "http://localhost.example/"}, who...), "--allow-network", ""},
		"a file":                     {append([]string{"notes", "--to", "file:///etc/passwd"}, who...), "address of an MCP server", ""},
		"a password in the address":  {append([]string{"notes", "--to", "http://a:b@127.0.0.1/"}, who...), "address of an MCP server", ""},
		"a strange tool":             {append([]string{"notes", "--to", here, "--only", "a;b"}, who...), "not the name of a tool", ""},
		"an empty variable":          {append([]string{"notes", "--to", here, "--key-env", "NOT_SET_AT_ALL"}, who...), "is empty", ""},
		"an empty file":              {append([]string{"notes", "--to", here, "--key-file", empty}, who...), "is empty", ""},
		"two keys":                   {append([]string{"notes", "--to", here, "--key-file", good, "--key-env", "LOCAL_KEY"}, who...), "not both", ""},
		"a key with a space":         {append([]string{"notes", "--to", here, "--key-env", "WITH_SPACE"}, who...), "cannot have", ""},
		"a key for a program":        {append(append([]string{"notes", "--key-env", "LOCAL_KEY"}, who...), "--", "sh"), "own environment", ""},
		"nobody says where":          {[]string{"notes", "--to", here}, "--application", ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := &sharing{notes: &notebook{to: io.Discard}}
			code, err := s.read(c.args)
			said := ""
			switch {
			case err != nil:
				said = err.Error()
			case code != 0:
				said = "usage"
			}
			if c.want == "" && said != "" || !strings.Contains(said, c.want) || s.key != c.key && c.want == "" {
				t.Errorf("%d %q with the key %q, want %q", code, said, s.key, c.want)
			}
		})
	}
}

func say(h http.Handler, method, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, "http://computer.invalid/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	r.Header.Set(clientHeader, "assistant\x1b[2J")
	r.Header.Set("Authorization", "Bearer of-an-agent")
	r.Header.Set("Cookie", "a=b")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestTheGuard(t *testing.T) {
	var got []string
	behind := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+string(raw))
		kind, body := "application/json", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"one"},{"name":"two"}],"nextCursor":"x"}}`
		if strings.Contains(string(raw), "stream") {
			kind, body = "text/event-stream", ": hi\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\nevent: message\r\ndata: "+body+"\r\n\r\n"
		}
		w.Header().Set("Content-Type", kind)
		_, _ = io.WriteString(w, body)
	})
	notes := &safe{}
	g := &guard{only: []string{"one"}, to: behind, notes: &notebook{to: notes}}
	for name, c := range map[string]struct {
		method, body string
		status       int
		passes       string
		answer       string
	}{
		"a tool that is shared":     {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"one","arguments":{"q":1}}}`, 200, `"name":"one"`, "result"},
		"a tool that is not":        {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"two"}}`, 200, "", "Unknown tool: two"},
		"two names, the last one":   {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"one","name":"two"}}`, 200, "", "Unknown tool: two"},
		"two methods":               {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"resources/read"}`, 200, "", "only tools"},
		"a name in capitals":        {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"NAME":"two"}}`, 200, "", "names no tool"},
		"the list":                  {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200, "tools/list", `"tools":[{"name":"one"}]`},
		"the list as a stream":      {"POST", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"stream"}}`, 200, "tools/list", `"tools":[{"name":"one"}]`},
		"files":                     {"POST", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, 200, "", "only tools"},
		"many at once":              {"POST", `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`, 400, "", "Not a message"},
		"nonsense":                  {"POST", `x`, 400, "", "Not a message"},
		"a note":                    {"POST", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 200, "notifications/initialized", ""},
		"an answer to the server":   {"POST", `{"jsonrpc":"2.0","id":7,"result":{}}`, 200, `"id":7`, ""},
		"listening":                 {"GET", "", 405, "", ""},
		"the end of a session":      {"DELETE", "ignored", 200, "DELETE ", ""},
		"something that is too big": {"POST", `{"jsonrpc":"2.0","x":"` + strings.Repeat("a", maxMessage) + `"}`, 413, "", "too large"},
	} {
		t.Run(name, func(t *testing.T) {
			got = nil
			w := say(g, c.method, c.body)
			if w.Code != c.status || !strings.Contains(w.Body.String(), c.answer) || strings.Contains(c.body, "tools/list") && strings.Contains(w.Body.String(), `{"name":"two"}`) {
				t.Errorf("%d %.300s", w.Code, w.Body)
			}
			if (len(got) > 0) != (c.passes != "") || c.passes != "" && !strings.Contains(got[0], c.passes) {
				t.Errorf("the server got %q", got)
			}
		})
	}
	if s := notes.String(); !strings.Contains(s, "one for assistant[2J") || strings.Contains(s, "\x1b") || !strings.Contains(s, "Refused: two for") {
		t.Errorf("the notes are %q", s)
	}
}

func TestTheForwarder(t *testing.T) {
	var got http.Header
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		got.Set("X-Path", r.URL.RequestURI())
		w.Header().Set("Mcp-Session-Id", "s1")
		w.Header().Set("Set-Cookie", "a=b")
		if status == http.StatusFound {
			w.Header().Set("Location", "http://192.0.2.7/")
		}
		w.WriteHeader(status)
	}))
	defer server.Close()
	notes := &safe{}
	s := &sharing{to: server.URL + "/mcp/?vault=1", key: "local-key", notes: &notebook{to: notes}}
	w := say(forwarder(s), http.MethodPost, `{}`)
	if w.Code != http.StatusOK || w.Header().Get("Mcp-Session-Id") != "s1" || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if got.Get("X-Path") != "/mcp/?vault=1" || got.Get("Authorization") != "Bearer local-key" || got.Get("Cookie") != "" || got.Get(clientHeader) != "" || got.Get("Mcp-Protocol-Version") != "2025-11-25" {
		t.Errorf("the server got %v", got)
	}
	status = http.StatusFound
	if w := say(forwarder(s), http.MethodPost, `{}`); w.Code != http.StatusBadGateway || w.Header().Get("Location") != "" {
		t.Errorf("another address: %d %v", w.Code, w.Header())
	}
	status = http.StatusUnauthorized
	if w := say(forwarder(s), http.MethodPost, `{}`); w.Code != http.StatusUnauthorized || !strings.Contains(notes.String(), "refuses the key") || strings.Contains(notes.String(), "local-key") {
		t.Errorf("a wrong key: %d %s", w.Code, notes)
	}
	server.Close()
	if w := say(forwarder(s), http.MethodPost, `{}`); w.Code != http.StatusBadGateway || !strings.Contains(notes.String(), "does not answer") {
		t.Errorf("nobody there: %d %s", w.Code, notes)
	}
}

const echoes = `while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG"
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\),.*/\1/p')
  case "$line" in
    *'"stop"'*) exit 3 ;;
    *'"wait"'*) ;;
    *'"initialize"'*) echo 'hello, not JSON'; echo '{"jsonrpc":"2.0","id":"q","method":"sampling/createMessage"}'; echo '{"jsonrpc":"2.0","id":'$id',"result":{"protocolVersion":"2025-11-25"}}' ;;
    *'"method"'*) [ -n "$id" ] && echo '{"jsonrpc":"2.0","id":'$id',"result":{"number":'$id'}}' ;;
  esac
done
`

func TestTheBridge(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	written := func() string {
		raw, _ := os.ReadFile(log) //nolint:gosec // the test chose the name
		return string(raw)
	}
	t.Setenv("LOG", log)
	notes := &safe{}
	b := &bridge{command: []string{"sh", "-c", echoes}, errors: io.Discard, notes: &notebook{to: notes}}
	defer b.close()
	for _, id := range []string{`"a"`, `7`} {
		if w := say(b, http.MethodPost, `{"jsonrpc":"2.0","id":`+id+`,"method":"initialize","params":{}}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":`+id) || !strings.Contains(w.Body.String(), "2025-11-25") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		if w := say(b, http.MethodPost, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != http.StatusAccepted {
			t.Errorf("a note: %d", w.Code)
		}
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if w := say(b, http.MethodPost, `{"jsonrpc":"2.0","id":"same","method":"tools/call"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"same"`) {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	b.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"wait"}`)))
	for begun := time.Now(); time.Since(begun) < 10*time.Second; time.Sleep(5 * time.Millisecond) {
		if strings.Contains(written(), "notifications/cancelled") {
			break
		}
	}
	if w := say(b, http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"stop"}`); w.Code != http.StatusBadGateway {
		t.Errorf("a program that ends: %d", w.Code)
	}
	if w := say(b, http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); w.Code != http.StatusOK {
		t.Errorf("after that: %d %s", w.Code, w.Body)
	}
	text := written()
	for want, times := range map[string]int{`"initialize"`: 1, `notifications/initialized`: 1, `notifications/cancelled`: 1, "answers no questions": 1} {
		if got := strings.Count(text, want); got != times {
			t.Errorf("the program read %s %d times, want %d", want, got, times)
		}
	}
	if !strings.Contains(notes.String(), "has ended") {
		t.Errorf("the notes are %q", notes)
	}
	missing := &bridge{command: []string{"/no/such/program"}, errors: io.Discard, notes: &notebook{to: notes}}
	defer missing.close()
	if w := say(missing, http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`); w.Code != http.StatusBadGateway {
		t.Errorf("no program: %d", w.Code)
	}
}

type fakePerson struct {
	mu    sync.Mutex
	lasts []time.Duration
	asked int
	err   error
}

func (f *fakePerson) Token(context.Context, string) (authzero.AccessToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return authzero.AccessToken{}, f.err
	}
	last := f.lasts[min(f.asked, len(f.lasts)-1)]
	f.asked++
	return authzero.AccessToken{Value: "x", Type: "DPoP", ExpiresAt: time.Now().Add(beforeEnd + last)}, nil
}

func (f *fakePerson) Authorize(r *http.Request, _ string) error {
	r.Header.Set("Authorization", "DPoP x")
	return nil
}

type office struct {
	mu       sync.Mutex
	sessions []string
	conns    chan *http.ClientConn
	socks    chan *tunnel.Conn
	refuse   func(n int) (int, string)
}

func (o *office) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.sessions = append(o.sessions, r.Header.Get(sessionHeader))
	n := len(o.sessions)
	o.mu.Unlock()
	if o.refuse != nil {
		if status, code := o.refuse(n); status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
			return
		}
	}
	key, _ := tunnel.Asks(r)
	conn, in, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+tunnel.Accept(key)+"\r\n"+sessionHeader+": s1\r\n\r\n")
	sock := tunnel.New(conn, in.Reader, false)
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	c, err := (&http.Transport{Protocols: p, DialContext: func(context.Context, string, string) (net.Conn, error) { return sock, nil }}).NewClientConn(context.Background(), "http", "computer.invalid:80")
	if err != nil {
		return
	}
	o.conns <- c
	o.socks <- sock
}

func keeping(t *testing.T, o *office, p *fakePerson, h http.Handler) (*safe, context.CancelFunc, chan error) {
	t.Helper()
	o.conns, o.socks = make(chan *http.ClientConn, 9), make(chan *tunnel.Conn, 9)
	server := httptest.NewServer(o)
	t.Cleanup(server.Close)
	notes := &safe{}
	l := &lines{sharing: &sharing{route: "notes", to: "http://127.0.0.1/", notes: &notebook{to: notes}}, person: p, resource: server.URL + "/computers", handler: h, transport: overHTTP1(&http.Transport{})}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	ended := make(chan error, 1)
	go func() { ended <- l.keep(ctx) }()
	return notes, cancel, ended
}

func TestRenewingLosesNoCall(t *testing.T) {
	began, goes := make(chan struct{}), make(chan struct{})
	first := sync.Once{}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		slow := false
		first.Do(func() { slow = true })
		if slow {
			close(began)
			<-goes
		}
		_, _ = io.WriteString(w, "done")
	})
	o := &office{}
	notes, cancel, ended := keeping(t, o, &fakePerson{lasts: []time.Duration{300 * time.Millisecond, time.Hour}}, h)
	call := func(c *http.ClientConn) string {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://computer.invalid/", nil)
		if err != nil {
			return err.Error()
		}
		a, err := c.RoundTrip(r)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = a.Body.Close() }()
		raw, _ := io.ReadAll(a.Body)
		return string(raw)
	}
	old, oldSock := <-o.conns, <-o.socks
	slow := make(chan string, 1)
	go func() { slow <- call(old) }()
	<-began
	if got := call(<-o.conns); got != "done" {
		t.Errorf("the new connection says %q", got)
	}
	close(goes)
	if got := <-slow; got != "done" {
		t.Errorf("the call on the old one says %q", got)
	}
	select {
	case <-oldSock.Done():
	case <-time.After(5 * time.Second):
		t.Error("the old connection stays")
	}
	o.mu.Lock()
	if !slices.Equal(o.sessions, []string{"", "s1"}) {
		t.Errorf("the sessions are %q", o.sessions)
	}
	o.mu.Unlock()
	cancel()
	if err := <-ended; err != nil || strings.Count(notes.String(), "Connected.") != 1 {
		t.Errorf("%v %s", err, notes)
	}
}

func TestHowSharingEnds(t *testing.T) {
	nobody := http.NotFoundHandler()
	hour := func() *fakePerson { return &fakePerson{lasts: []time.Duration{time.Hour}} }
	for name, c := range map[string]struct {
		code int
		want error
	}{"another computer": {tunnel.Replaced, errTaken}, "taken back": {tunnel.AccessEnded, errEnded}} {
		t.Run(name, func(t *testing.T) {
			o := &office{}
			_, _, ended := keeping(t, o, hour(), nobody)
			_ = (<-o.socks).CloseWith(c.code, "")
			if err := <-ended; !errors.Is(err, c.want) {
				t.Errorf("it ended with %v", err)
			}
		})
	}
	t.Run("the server restarts", func(t *testing.T) {
		o := &office{}
		_, cancel, ended := keeping(t, o, hour(), nobody)
		_ = (<-o.socks).CloseWith(tunnel.GoingAway, "")
		<-o.socks
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
	t.Run("the server is away at first", func(t *testing.T) {
		o := &office{refuse: func(n int) (int, string) {
			if n == 1 {
				return http.StatusServiceUnavailable, "unavailable"
			}
			return 0, ""
		}}
		notes, _, _ := keeping(t, o, hour(), nobody)
		<-o.socks
		if !strings.Contains(notes.String(), "Trying again") {
			t.Errorf("the notes are %q", notes)
		}
	})
	for code, status := range map[string]int{"not_found": 404, "insufficient_scope": 403, "replaced": 409} {
		t.Run(code, func(t *testing.T) {
			o := &office{refuse: func(int) (int, string) { return status, code }}
			_, _, ended := keeping(t, o, hour(), nobody)
			if err := <-ended; err == nil || code == "replaced" && !errors.Is(err, errTaken) {
				t.Errorf("it ended with %v", err)
			}
		})
	}
	t.Run("the sign-in is over", func(t *testing.T) {
		_, _, ended := keeping(t, &office{}, &fakePerson{err: &authzero.Problem{Code: "invalid_grant"}}, nobody)
		if err := <-ended; !errors.Is(err, errEnded) {
			t.Errorf("it ended with %v", err)
		}
	})
}
