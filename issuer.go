package authzero

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const metadataFresh = time.Hour

type serverMetadata struct {
	Issuer        string `json:"issuer"`
	KeySet        string `json:"jwks_uri"`
	Token         string `json:"token_endpoint"`
	Introspection string `json:"introspection_endpoint"`
	Authorize     string `json:"authorization_endpoint"`
	Pushed        string `json:"pushed_authorization_request_endpoint"`
	Revocation    string `json:"revocation_endpoint"`
}

type issuer struct {
	name   string
	url    *url.URL
	http   *http.Client
	now    func() time.Time
	gate   gate
	found  *serverMetadata
	loaded time.Time
}

func newIssuer(name string, c *http.Client, now func() time.Time) (*issuer, error) {
	u, err := parseIssuer(name)
	if err != nil {
		return nil, err
	}
	return &issuer{name: name, url: u, http: httpClient(c), now: clockOr(now), gate: newGate()}, nil
}

func (i *issuer) metadata(ctx context.Context) (serverMetadata, error) {
	if err := i.gate.enter(ctx); err != nil {
		return serverMetadata{}, err
	}
	defer i.gate.leave()
	if i.found != nil && i.now().Sub(i.loaded) < metadataFresh {
		return *i.found, nil
	}
	origin := i.url.Scheme + "://" + i.url.Host
	var a answer
	var err error
	for _, address := range []string{origin + "/.well-known/oauth-authorization-server" + i.url.EscapedPath(), i.name + "/.well-known/openid-configuration"} {
		if a, err = fetch(ctx, i.http, address); err != nil {
			return serverMetadata{}, err
		}
		if a.status != http.StatusNotFound {
			break
		}
	}
	var found serverMetadata
	if a.status != http.StatusOK || json.Unmarshal(a.body, &found) != nil {
		return serverMetadata{}, fmt.Errorf("authzero: %s answered %d and no metadata", i.name, a.status)
	}
	if found.Issuer != i.name {
		return serverMetadata{}, fmt.Errorf("authzero: the metadata at %s belongs to another issuer", i.name)
	}
	i.found, i.loaded = &found, i.now()
	return found, nil
}

func (i *issuer) endpoint(ctx context.Context, name string, of func(serverMetadata) string) (string, error) {
	m, err := i.metadata(ctx)
	if err != nil {
		return "", err
	}
	u, err := parseAddress("the "+name+" of the issuer", of(m))
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" && i.url.Scheme == "https" {
		return "", fmt.Errorf("authzero: the %s of the issuer has to be an https address", name)
	}
	return u.String(), nil
}
