package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/authzerodotdev/authzero-go"
)

func TestWhatAProjectMayNotSay(t *testing.T) {
	good := `{"application":"https://a.example","client":"c","scopes":["x:read"],"environment":{"X_URL":"/relay/x"}}`
	for name, c := range map[string]struct{ text, want string }{
		"good":                   {good, ""},
		"an MCP server":          {strings.Replace(good, "/relay/x", "/mcp/support", 1), ""},
		"deeper in a route":      {strings.Replace(good, "/relay/x", "/relay/x/v1", 1), ""},
		"not JSON":               {"x", "authzero.json"},
		"two objects":            {good + good, "after the object"},
		"a field nobody knows":   {strings.Replace(good, "client", "secret", 1), "secret"},
		"no variable":            {strings.Replace(good, `"X_URL":"/relay/x"`, "", 1), "environment"},
		"a strange variable":     {strings.Replace(good, "X_URL", "X URL", 1), "not a name"},
		"another part of us":     {strings.Replace(good, "/relay/x", "/oauth/token", 1), "path of Relay"},
		"all routes":             {strings.Replace(good, "/relay/x", "/relay", 1), "path of Relay"},
		"a way up":               {strings.Replace(good, "/relay/x", "/relay/x/../../oauth", 1), "path of Relay"},
		"a hidden way up":        {strings.Replace(good, "/relay/x", "/relay/x/%2e%2e", 1), "path of Relay"},
		"an address":             {strings.Replace(good, "/relay/x", "https://elsewhere.example/relay/x", 1), "path of Relay"},
		"something after the ?":  {strings.Replace(good, "/relay/x", "/relay/x?y", 1), "path of Relay"},
		"a slash at the end":     {strings.Replace(good, "/relay/x", "/relay/x/", 1), "path of Relay"},
		"an empty part":          {strings.Replace(good, "/relay/x", "/relay//x", 1), "path of Relay"},
		"a percent sign by hand": {strings.Replace(good, "/relay/x", "/relay/x%", 1), "path of Relay"},
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "authzero.json")
			if err := os.WriteFile(file, []byte(c.text), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := readProject(file)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%v, want %q", err, c.want)
			}
		})
	}
	if _, err := readProject(filepath.Join(t.TempDir(), "authzero.json")); err == nil || !strings.Contains(err.Error(), "relay/run") {
		t.Errorf("no file: %v", err)
	}
}

type fakeAccess struct {
	err   error
	asked []string
}

func (f *fakeAccess) Authorize(r *http.Request, resource string) error {
	f.asked = append(f.asked, resource)
	r.Header.Set("Authorization", "DPoP token")
	return f.err
}

func TestTheDoorAfterASignInOverHTTP2(t *testing.T) {
	var spoken []string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { spoken = append(spoken, r.Proto) }))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport)
	get := func(client *http.Client, address string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", address, res.StatusCode)
		}
	}
	get(&http.Client{Transport: transport}, server.URL)
	p := project{Application: server.URL, Client: "c", Environment: map[string]string{"TOOLS": "/mcp/support"}}
	d, closeDoor, err := openDoor(t.Context(), p, &fakeAccess{}, transport)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDoor()
	address, _ := strings.CutPrefix(d.environment()[0], "TOOLS=")
	get(http.DefaultClient, address)
	if !slices.Equal(spoken, []string{"HTTP/2.0", "HTTP/1.1"}) {
		t.Errorf("spoken: %v", spoken)
	}
}

func TestTheDoor(t *testing.T) {
	var got *http.Request
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got, body = r, string(raw)
		w.Header().Set("WWW-Authenticate", "Bearer resource_metadata=x")
		w.Header().Set("X-Kept", "yes")
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()
	a := &fakeAccess{}
	p := project{Application: server.URL + "/base", Client: "c", Environment: map[string]string{"GITHUB": "/relay/github", "TOOLS": "/mcp/support"}}
	d, closeDoor, err := openDoor(t.Context(), p, a, &http.Transport{})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDoor()
	environment := d.environment()
	slices.Sort(environment)
	github, _ := strings.CutPrefix(environment[0], "GITHUB=")
	tools, _ := strings.CutPrefix(environment[1], "TOOLS=")
	origin := "http://" + d.host + "/"

	for name, c := range map[string]struct {
		address  string
		change   func(*http.Request)
		status   int
		path     string
		resource string
	}{
		"a call":                   {address: github + "/repos/a%2Fb?x=1&y=%20", status: http.StatusTeapot, path: "/base/relay/github/repos/a%2Fb?x=1&y=%20", resource: p.Application + "/relay"},
		"a slash at the end":       {address: github + "/repos/", status: http.StatusTeapot, path: "/base/relay/github/repos/", resource: p.Application + "/relay"},
		"an MCP server":            {address: tools, status: http.StatusTeapot, path: "/base/mcp/support", resource: p.Application + "/mcp/support"},
		"without the random part":  {address: origin + "relay/github", status: http.StatusNotFound},
		"another random part":      {address: origin + "AAAAAAAAAAAAAAAAAAAAAAAAAA/relay/github", status: http.StatusNotFound},
		"a page in the browser":    {address: github, change: func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.example") }, status: http.StatusNotFound},
		"another host name":        {address: github, change: func(r *http.Request) { r.Host = "rebound.example" }, status: http.StatusNotFound},
		"another route":            {address: origin + d.pass + "/relay/gitlab", status: http.StatusForbidden},
		"a route that begins so":   {address: github + "-two/x", status: http.StatusForbidden},
		"another part of AuthZero": {address: origin + d.pass + "/oauth/token", status: http.StatusForbidden},
		"a hidden way up":          {address: github + "/%2e%2e/gitlab", status: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			got, a.asked = nil, nil
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.address, strings.NewReader("hello"))
			if err != nil {
				t.Fatal(err)
			}
			for name, v := range map[string]string{"Authorization": "Bearer mine", "Cookie": "a=b", "X-Forwarded-For": "1.2.3.4", "X-Mine": "kept"} {
				r.Header.Set(name, v)
			}
			if c.change != nil {
				c.change(r)
			}
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != c.status {
				t.Fatalf("status %d, want %d", res.StatusCode, c.status)
			}
			if c.path == "" {
				if got != nil || a.asked != nil {
					t.Error("it was passed on")
				}
				return
			}
			if got.RequestURI != c.path || body != "hello" || got.Header.Get("Authorization") != "DPoP token" || got.Header.Get("Cookie")+got.Header.Get("X-Forwarded-For") != "" || got.Header.Get("X-Mine") != "kept" || "http://"+got.Host != server.URL {
				t.Errorf("AuthZero received %s %v %q", got.RequestURI, got.Header, body)
			}
			if !slices.Equal(a.asked, []string{c.resource}) || res.Header.Get("WWW-Authenticate") != "" || res.Header.Get("X-Kept") != "yes" {
				t.Errorf("asked for %v, answered %v", a.asked, res.Header)
			}
		})
	}
	for want, err := range map[int]error{
		http.StatusUnauthorized: &authzero.Problem{Code: "invalid_grant"},
		http.StatusBadGateway:   errors.New("no network"),
	} {
		a.err = err
		res, err := http.Get(github) //nolint:gosec,noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("status %d, want %d", res.StatusCode, want)
		}
	}
}

func TestTheCommandLine(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		code int
		want string
	}{
		"nothing":            {nil, wrongUse, "usage"},
		"no program":         {[]string{"run", "--"}, wrongUse, "usage"},
		"an unknown option":  {[]string{"run", "--token", "x", "--", "sh"}, wrongUse, "usage"},
		"an unknown program": {[]string{"run", "--", "no-such-program-here"}, notStarted, "no-such-program-here"},
		"no project":         {[]string{"run", "--project", "no-such-file.json", "--", "go"}, wrongUse, "no-such-file.json"},
		"help":               {[]string{"help"}, 0, "usage"},
	} {
		t.Run(name, func(t *testing.T) {
			var said bytes.Buffer
			if code := command(c.args, strings.NewReader(""), &said, &said); code != c.code || !strings.Contains(said.String(), c.want) {
				t.Errorf("%d: %s", code, said.String())
			}
		})
	}
}
