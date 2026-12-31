package authzero

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"strings"
)

const (
	consoleIssuer = "https://console.authzero.dev"
	scopeManage   = "op:manage"
)

type Management struct {
	service *Service
	base    string
}

func NewManagement(cfg ServiceConfig) (*Management, error) {
	cfg.Issuer = cmp.Or(cfg.Issuer, consoleIssuer)
	cfg.Resource = cmp.Or(cfg.Resource, cfg.Issuer+"/api")
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{scopeManage}
	}
	cfg.DPoP = true
	s, err := NewService(cfg)
	if err != nil {
		return nil, err
	}
	return &Management{service: s, base: cfg.Issuer + "/api/v1"}, nil
}

func (m *Management) Do(ctx context.Context, method, path string, in, out any) error {
	if !strings.HasPrefix(path, "/") {
		return errors.New("authzero: the path has to begin with a slash, such as /applications")
	}
	named, _, _ := strings.Cut(path, "?")
	for part := range strings.SplitSeq(named[1:], "/") {
		if clear, err := url.PathUnescape(part); err != nil || strings.Trim(clear, ".") == "" && len(clear) < 3 {
			return errors.New("authzero: a part of the path cannot be empty or only dots")
		}
	}
	return m.service.call(ctx, method, m.base+path, in, out)
}
