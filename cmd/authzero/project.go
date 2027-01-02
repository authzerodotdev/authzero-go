package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	defaultProject = "authzero.json"
	maxProject     = 64 << 10
)

var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type project struct {
	Application string            `json:"application"`
	Client      string            `json:"client"`
	Scopes      []string          `json:"scopes"`
	Environment map[string]string `json:"environment"`
}

func readNames(name string) (project, error) {
	f, err := os.Open(name) //nolint:gosec // the person names the file
	if errors.Is(err, os.ErrNotExist) {
		return project{}, fmt.Errorf("there is no %s here; see https://developers.authzero.dev/relay/run%w", name, silent{err})
	}
	if err != nil {
		return project{}, err
	}
	defer func() { _ = f.Close() }()
	var p project
	d := json.NewDecoder(io.LimitReader(f, maxProject))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return project{}, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return project{}, fmt.Errorf("%s: there is something after the object", name)
	}
	if p.Application == "" || p.Client == "" {
		return project{}, fmt.Errorf("%s needs application and client", name)
	}
	return p, nil
}

func readProject(name string) (project, error) {
	p, err := readNames(name)
	if err != nil {
		return project{}, err
	}
	if len(p.Environment) == 0 {
		return project{}, fmt.Errorf("%s needs environment", name)
	}
	for variable, path := range p.Environment {
		if !variableName.MatchString(variable) {
			return project{}, fmt.Errorf("%s: %q is not a name for a variable", name, variable)
		}
		if _, ok := resourceOf(path); !ok {
			return project{}, fmt.Errorf("%s: %s has to be a path of Relay or of an MCP server, such as /relay/github or /mcp/support", name, variable)
		}
	}
	return p, nil
}

type silent struct{ error }

func (silent) Error() string   { return "" }
func (s silent) Unwrap() error { return s.error }

func resourceOf(path string) (string, bool) {
	parts, ok := partsOf(path)
	switch {
	case !ok || len(parts) < 2:
		return "", false
	case parts[0] == "relay":
		return "/relay", true
	case parts[0] == "mcp":
		return "/mcp/" + parts[1], true
	}
	return "", false
}

func partsOf(path string) ([]string, bool) {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok || strings.ContainsAny(path, "?#\\") {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for _, part := range parts {
		plain, err := url.PathUnescape(part)
		if err != nil || plain == "" || plain == "." || plain == ".." || strings.ContainsAny(plain, "\\") {
			return nil, false
		}
	}
	return parts, true
}

func (p project) resources() []string {
	var out []string
	for _, path := range p.Environment {
		if r, ok := resourceOf(path); ok && !slices.Contains(out, p.Application+r) {
			out = append(out, p.Application+r)
		}
	}
	slices.Sort(out)
	return out
}

func (p project) destination(path string) (string, bool) {
	trimmed := strings.TrimSuffix(path, "/")
	if _, ok := partsOf(trimmed); !ok {
		return "", false
	}
	for _, allowed := range p.Environment {
		if trimmed == allowed || strings.HasPrefix(trimmed, allowed+"/") {
			r, ok := resourceOf(allowed)
			return p.Application + r, ok
		}
	}
	return "", false
}
