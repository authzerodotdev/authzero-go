package authzero

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const toolNotFound = "mcp_tool_not_found"

type MCPServers struct {
	m    *Management
	base string
}

func (m *Management) MCPServers(application string) *MCPServers {
	return &MCPServers{m: m, base: "/applications/" + url.PathEscape(application) + "/relay"}
}

type NewMCPServer struct {
	Key          string       `json:"key"`
	Name         string       `json:"name,omitempty"`
	Instructions string       `json:"instructions,omitempty"`
	Domain       string       `json:"domain,omitempty"`
	Plans        []MCPPlanUse `json:"plans,omitempty"`
}

type MCPServerChanges struct {
	Name         *string       `json:"name,omitempty"`
	Instructions *string       `json:"instructions,omitempty"`
	Paused       *bool         `json:"paused,omitempty"`
	Domain       *string       `json:"domain,omitempty"`
	Plans        *[]MCPPlanUse `json:"plans,omitempty"`
}

type MCPPlanUse struct {
	Route      string   `json:"route"`
	Operations []string `json:"operations"`
}

type MCPServer struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Instructions string `json:"instructions"`
	Paused       bool   `json:"paused"`
	URL          string `json:"url"`
	Domain       string `json:"domain"`
	Routes       []struct {
		Route       string   `json:"route"`
		Permissions []string `json:"permissions"`
	} `json:"routes"`
	Tools []MCPTool `json:"tools"`
	Plans []struct {
		MCPPlanUse
		Closed []string `json:"closed"`
	} `json:"plans"`
	Warnings []struct {
		Code  string   `json:"code"`
		Tools []string `json:"tools"`
	} `json:"warnings"`
	CreatedAt time.Time `json:"created_at"`
}

type MCPTool struct {
	Name             string    `json:"name"`
	Title            string    `json:"title"`
	Says             string    `json:"says"`
	Route            string    `json:"route"`
	State            string    `json:"state"`
	Changes          bool      `json:"changes"`
	Scopes           []string  `json:"scopes"`
	LatestVersion    int       `json:"latest_version"`
	PublishedVersion int       `json:"published_version"`
	CreatedAt        time.Time `json:"created_at"`
}

type MCPToolProblem struct {
	At      string `json:"at"`
	Message string `json:"message"`
}

type MCPToolCheck struct {
	Problems   []MCPToolProblem `json:"problems"`
	Weak       []MCPToolProblem `json:"weak"`
	Definition json.RawMessage  `json:"definition"`
}

type APIDescription struct {
	Title      string `json:"title"`
	Version    string `json:"version"`
	Server     string `json:"server"`
	Operations []struct {
		Operation string `json:"operation"`
		Method    string `json:"method"`
		Path      string `json:"path"`
		Says      string `json:"says"`
		Tool      string `json:"tool"`
		Reason    string `json:"reason"`
	} `json:"operations"`
	Unnamed int `json:"unnamed"`
	Unfit   []struct {
		Server   string           `json:"mcp_server"`
		Tool     string           `json:"tool"`
		Version  int              `json:"version"`
		Problems []MCPToolProblem `json:"problems"`
	} `json:"unfit"`
}

type MCPPlan struct {
	ID          string          `json:"id"`
	Route       string          `json:"route"`
	Source      json.RawMessage `json:"source"`
	Uses        int             `json:"uses"`
	FirstUsedAt time.Time       `json:"first_used_at"`
	LastUsedAt  time.Time       `json:"last_used_at"`
}

func (s *MCPServers) server(key string, more ...string) string {
	return s.path("mcp-servers", append([]string{key}, more...)...)
}

func (s *MCPServers) route(key string, more ...string) string {
	return s.path("routes", append([]string{key}, more...)...)
}

func (s *MCPServers) path(kind string, parts ...string) string {
	at := s.base + "/" + kind
	for _, p := range parts {
		at += "/" + url.PathEscape(p)
	}
	return at
}

func (s *MCPServers) List(ctx context.Context) ([]MCPServer, error) {
	var out struct {
		Servers []MCPServer `json:"mcp_servers"`
	}
	err := s.m.Do(ctx, http.MethodGet, s.path("mcp-servers"), nil, &out)
	return out.Servers, err
}

func (s *MCPServers) Get(ctx context.Context, key string) (out MCPServer, err error) {
	return out, s.m.Do(ctx, http.MethodGet, s.server(key), nil, &out)
}

func (s *MCPServers) Create(ctx context.Context, in NewMCPServer) (out MCPServer, err error) {
	return out, s.m.Do(ctx, http.MethodPost, s.path("mcp-servers"), in, &out)
}

func (s *MCPServers) Change(ctx context.Context, key string, in MCPServerChanges) (out MCPServer, err error) {
	return out, s.m.Do(ctx, http.MethodPatch, s.server(key), in, &out)
}

func (s *MCPServers) Delete(ctx context.Context, key string) error {
	return s.m.Do(ctx, http.MethodDelete, s.server(key), nil, nil)
}

func (s *MCPServers) DescribeAPI(ctx context.Context, route string, openAPI []byte) (out APIDescription, err error) {
	return out, s.m.Do(ctx, http.MethodPut, s.route(route, "api-description"), map[string]string{"document": string(openAPI)}, &out)
}

func (s *MCPServers) Allow(ctx context.Context, key, route string, permissions ...string) error {
	return s.m.Do(ctx, http.MethodPut, s.route(route, "mcp-servers", key), map[string][]string{"permissions": permissions}, nil)
}

func (s *MCPServers) Disallow(ctx context.Context, key, route string) error {
	return s.m.Do(ctx, http.MethodDelete, s.route(route, "mcp-servers", key), nil, nil)
}

func (s *MCPServers) Draft(ctx context.Context, route, operation string) (json.RawMessage, error) {
	var out struct {
		Source json.RawMessage `json:"source"`
	}
	err := s.m.Do(ctx, http.MethodGet, s.route(route, "api-description", "operations", operation), nil, &out)
	return out.Source, err
}

func (s *MCPServers) Check(ctx context.Context, route string, source json.RawMessage) (out MCPToolCheck, err error) {
	return out, s.m.Do(ctx, http.MethodPost, s.route(route, "api-description", "check"), map[string]any{"source": source}, &out)
}

func (s *MCPServers) Publish(ctx context.Context, key, route string, source json.RawMessage) (out MCPTool, err error) {
	var named struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(source, &named) != nil || named.Name == "" {
		return out, errors.New("authzero: a tool is a JSON object with a name")
	}
	tool, in := s.server(key, "tools", named.Name), map[string]any{"route": route, "source": source}
	var made struct {
		Version int `json:"version"`
	}
	err = s.m.Do(ctx, http.MethodPost, tool+"/versions", in, &made)
	var p *Problem
	if errors.As(err, &p) && p.Code == toolNotFound {
		made.Version = 1
		err = s.m.Do(ctx, http.MethodPost, s.server(key, "tools"), in, nil)
	}
	if err != nil {
		return out, err
	}
	return out, s.m.Do(ctx, http.MethodPut, tool+"/publication", map[string]int{"version": made.Version}, &out)
}

func (s *MCPServers) Version(ctx context.Context, key, tool string, version int) (json.RawMessage, error) {
	var out struct {
		Source json.RawMessage `json:"source"`
	}
	err := s.m.Do(ctx, http.MethodGet, s.server(key, "tools", tool, "versions", strconv.Itoa(version)), nil, &out)
	return out.Source, err
}

func (s *MCPServers) Unpublish(ctx context.Context, key, tool string) error {
	return s.m.Do(ctx, http.MethodDelete, s.server(key, "tools", tool, "publication"), nil, nil)
}

func (s *MCPServers) DeleteTool(ctx context.Context, key, tool string) error {
	return s.m.Do(ctx, http.MethodDelete, s.server(key, "tools", tool), nil, nil)
}

func (s *MCPServers) Plans(ctx context.Context, key string) ([]MCPPlan, error) {
	var out struct {
		Plans []MCPPlan `json:"plans"`
	}
	err := s.m.Do(ctx, http.MethodGet, s.server(key, "plans"), nil, &out)
	return out.Plans, err
}

func (s *MCPServers) ForgetPlan(ctx context.Context, key, plan string) error {
	return s.m.Do(ctx, http.MethodDelete, s.server(key, "plans", plan), nil, nil)
}
