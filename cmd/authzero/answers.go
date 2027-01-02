package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxMessage     = 8 << 20
	maxLine        = 32 << 20
	unknownMethod  = -32601
	invalidParams  = -32602
	invalidRequest = -32600
	discoverLimit  = 5 * time.Second
	leaveLimit     = 3 * time.Second
)

var (
	quietLog = log.New(io.Discard, "", 0) //nolint:forbidigo // net/http takes only this, and it says nothing

	passes = []string{"initialize", "server/discover", "ping", "tools/list", "tools/call"}

	errGone = errors.New("the program ended")
)

type message map[string]json.RawMessage

func (m message) text(name string) string {
	var out string
	_ = json.Unmarshal(m[name], &out)
	return out
}

func (m message) encode() []byte {
	raw, _ := json.Marshal(m)
	return raw
}

func readMessage(raw []byte) (message, bool) {
	var m message
	if json.Unmarshal(raw, &m) != nil || m == nil || m.text("jsonrpc") != "2.0" {
		return nil, false
	}
	return m, true
}

func wrong(id json.RawMessage, code int, says string) message {
	said, _ := json.Marshal(map[string]any{"code": code, "message": says})
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "error": said}
}

func answer(w http.ResponseWriter, status int, m message) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(m.encode())
}

type guard struct {
	only  []string
	to    http.Handler
	notes *notebook
}

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		r.Body, r.ContentLength = http.NoBody, 0
		g.to.ServeHTTP(w, r)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
	if err != nil {
		answer(w, http.StatusRequestEntityTooLarge, wrong(nil, invalidRequest, "The message is too large"))
		return
	}
	m, ok := readMessage(raw)
	if !ok {
		answer(w, http.StatusBadRequest, wrong(nil, invalidRequest, "Not a message of MCP"))
		return
	}
	method, id := m.text("method"), m["id"]
	reply := len(m["method"]) == 0 && len(id) > 0 && (len(m["result"]) > 0 || len(m["error"]) > 0)
	if !reply && !strings.HasPrefix(method, "notifications/") && !slices.Contains(passes, method) {
		answer(w, http.StatusOK, wrong(id, unknownMethod, "This computer shares only tools"))
		return
	}
	if method == "tools/call" {
		var params message
		if json.Unmarshal(m["params"], &params) != nil || params.text("name") == "" {
			answer(w, http.StatusOK, wrong(id, invalidParams, "The call names no tool"))
			return
		}
		name := params.text("name")
		if len(g.only) > 0 && !slices.Contains(g.only, name) {
			g.notes.say("Refused: %s for %s", plain(name), plain(r.Header.Get(clientHeader)))
			answer(w, http.StatusOK, wrong(id, invalidParams, "Unknown tool: "+name))
			return
		}
		g.notes.call(name, r.Header.Get(clientHeader))
		m["params"] = params.encode()
	}
	body := m.encode()
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	if method != "tools/list" || len(g.only) == 0 {
		g.to.ServeHTTP(w, r)
		return
	}
	h := &held{header: http.Header{}}
	g.to.ServeHTTP(h, r)
	kind, _, _ := mime.ParseMediaType(h.header.Get("Content-Type"))
	out, ok := h.body.Bytes(), true
	switch kind {
	case "application/json":
		out, ok = g.fewer(out)
	case "text/event-stream":
		out, ok = g.events(out)
	}
	if !ok || h.cut {
		answer(w, http.StatusBadGateway, wrong(id, invalidRequest, "The list of tools cannot be read"))
		return
	}
	for name, values := range h.header {
		w.Header()[name] = values
	}
	w.Header().Del("Content-Length")
	w.WriteHeader(max(h.status, http.StatusOK))
	_, _ = w.Write(out)
}

func (g *guard) fewer(raw []byte) ([]byte, bool) {
	m, ok := readMessage(raw)
	if !ok {
		return nil, false
	}
	if len(m["result"]) == 0 {
		return raw, true
	}
	var result message
	var tools []json.RawMessage
	if json.Unmarshal(m["result"], &result) != nil || json.Unmarshal(result["tools"], &tools) != nil {
		return nil, false
	}
	left := []json.RawMessage{}
	for _, t := range tools {
		var one message
		if json.Unmarshal(t, &one) == nil && slices.Contains(g.only, one.text("name")) {
			left = append(left, one.encode())
		}
	}
	result["tools"], _ = json.Marshal(left)
	m["result"] = result.encode()
	return m.encode(), true
}

func (g *guard) events(raw []byte) ([]byte, bool) {
	var out bytes.Buffer
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(raw))
	for event := range strings.SplitSeq(text, "\n\n") {
		var data []string
		for line := range strings.SplitSeq(event, "\n") {
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(rest, " "))
			}
		}
		whole := strings.TrimSpace(strings.Join(data, "\n"))
		if whole == "" {
			continue
		}
		one, ok := g.fewer([]byte(whole))
		if !ok {
			return nil, false
		}
		out.WriteString("data: " + strings.ReplaceAll(string(one), "\n", "") + "\n\n")
	}
	return out.Bytes(), true
}

type held struct {
	header http.Header
	status int
	body   bytes.Buffer
	cut    bool
}

func (h *held) Header() http.Header { return h.header }

func (h *held) WriteHeader(status int) {
	if h.status == 0 {
		h.status = status
	}
}

func (h *held) Write(p []byte) (int, error) {
	if h.body.Len()+len(p) > maxMessage {
		h.cut = true
		return 0, io.ErrShortWrite
	}
	return h.body.Write(p)
}

func forwarder(s *sharing) http.Handler {
	to, _ := url.Parse(s.to)
	dial := &net.Dialer{Timeout: endLimit}
	if !s.network {
		dial.Control = func(_, address string, _ syscall.RawConn) error {
			if at, _, err := net.SplitHostPort(address); err != nil || !net.ParseIP(at).IsLoopback() {
				return errors.New("this is not this computer")
			}
			return nil
		}
	}
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL, p.Out.Host = to, ""
			p.Out.Header = http.Header{"User-Agent": {"authzero"}}
			for name, values := range p.In.Header {
				if name == "Accept" || name == "Content-Type" || strings.HasPrefix(name, "Mcp-") {
					p.Out.Header[name] = values
				}
			}
			if s.key != "" {
				p.Out.Header.Set("Authorization", "Bearer "+s.key)
			}
		},
		Transport:     &http.Transport{DialContext: dial.DialContext, DisableCompression: true, IdleConnTimeout: time.Minute},
		FlushInterval: -1, ErrorLog: quietLog,
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode >= 300 && r.StatusCode < 400 {
				return errors.New("it sends the request to another address")
			}
			if r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden {
				s.notes.say("%s refuses the key. Check --key-env or --key-file.", s.to)
			}
			for name := range r.Header {
				if name != "Content-Type" && name != "Content-Length" && !strings.HasPrefix(name, "Mcp-") {
					delete(r.Header, name)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				s.notes.say("%s does not answer: %s", s.to, plain(err.Error()))
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

type bridge struct {
	command []string
	errors  io.Writer
	notes   *notebook

	mu  sync.Mutex
	now *running
}

type running struct {
	child *exec.Cmd
	in    io.WriteCloser
	gone  chan struct{}

	writing sync.Mutex
	mu      sync.Mutex
	next    int
	waits   map[int]chan message

	greeting sync.Mutex
	greeted  message
	told     sync.Once
}

func (b *bridge) program() (*running, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.now != nil {
		select {
		case <-b.now.gone:
		default:
			return b.now, nil
		}
	}
	child := exec.Command(b.command[0], b.command[1:]...) //nolint:gosec,noctx // the person names the program, and close ends it
	child.Stderr = b.errors
	in, err := child.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := child.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := child.Start(); err != nil {
		return nil, err
	}
	p := &running{child: child, in: in, gone: make(chan struct{}), waits: map[int]chan message{}}
	go p.listen(out)
	b.now = p
	return p, nil
}

func (b *bridge) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.now == nil {
		return
	}
	_ = b.now.in.Close()
	late := time.AfterFunc(leaveLimit, func() { _ = b.now.child.Process.Kill() })
	defer late.Stop()
	<-b.now.gone
}

func (p *running) listen(out io.Reader) {
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, maxLine)
	for lines.Scan() {
		m, ok := readMessage(lines.Bytes())
		if !ok {
			continue
		}
		if len(m["method"]) > 0 {
			if id := m["id"]; len(id) > 0 {
				back := wrong(id, unknownMethod, "This client answers no questions")
				if m.text("method") == "ping" {
					back = message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "result": json.RawMessage(`{}`)}
				}
				go func() { _ = p.write(back) }()
			}
			continue
		}
		id, err := strconv.Atoi(string(bytes.TrimSpace(m["id"])))
		if err != nil {
			continue
		}
		p.mu.Lock()
		to, ok := p.waits[id]
		delete(p.waits, id)
		p.mu.Unlock()
		if ok {
			to <- m
		}
	}
	_ = p.in.Close()
	_ = p.child.Process.Kill()
	_ = p.child.Wait()
	close(p.gone)
}

func (p *running) write(m message) error {
	p.writing.Lock()
	defer p.writing.Unlock()
	_, err := p.in.Write(append(m.encode(), '\n'))
	return err
}

func (p *running) ask(ctx context.Context, m message) (message, error) {
	id, back := m["id"], make(chan message, 1)
	p.mu.Lock()
	p.next++
	number := p.next
	p.waits[number] = back
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waits, number)
		p.mu.Unlock()
	}()
	own := json.RawMessage(strconv.Itoa(number))
	m["id"] = own
	if err := p.write(m); err != nil {
		return nil, err
	}
	select {
	case got := <-back:
		got["id"] = id
		return got, nil
	case <-p.gone:
		return nil, errGone
	case <-ctx.Done():
		if m.text("method") != "initialize" {
			params, _ := json.Marshal(map[string]any{"requestId": own})
			go func() {
				_ = p.write(message{"jsonrpc": json.RawMessage(`"2.0"`), "method": json.RawMessage(`"notifications/cancelled"`), "params": params})
			}()
		}
		return nil, ctx.Err()
	}
}

func (p *running) greet(ctx context.Context, m message) (message, error) {
	p.greeting.Lock()
	defer p.greeting.Unlock()
	if p.greeted == nil {
		id := m["id"]
		got, err := p.ask(ctx, m)
		if err != nil || len(got["error"]) > 0 {
			return got, err
		}
		p.greeted, m["id"] = got, id
	}
	return message{"jsonrpc": p.greeted["jsonrpc"], "id": m["id"], "result": p.greeted["result"]}, nil
}

func (b *bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusOK)
		return
	}
	raw, err := io.ReadAll(r.Body)
	m, ok := readMessage(raw)
	if err != nil || !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p, err := b.program()
	if err != nil {
		b.notes.say("%s does not start: %v", plain(b.command[0]), err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	method := m.text("method")
	if len(m["id"]) == 0 || method == "" {
		if method == "notifications/initialized" {
			p.told.Do(func() { _ = p.write(m) })
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ctx := r.Context()
	var got message
	switch method {
	case "initialize":
		got, err = p.greet(ctx, m)
	case "server/discover":
		trying, cancel := context.WithTimeout(ctx, discoverLimit)
		defer cancel()
		if got, err = p.ask(trying, m); errors.Is(err, context.DeadlineExceeded) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	default:
		got, err = p.ask(ctx, m)
	}
	if err != nil {
		if errors.Is(err, errGone) {
			b.notes.say("%s has ended. It starts again with the next call.", plain(b.command[0]))
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	answer(w, http.StatusOK, got)
}
