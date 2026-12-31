package authzero

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	userAgent      = "authzero-go"
	requestTimeout = 10 * time.Second
	maxAnswer      = 4 << 20
)

func local(u *url.URL) bool {
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}

func parseAddress(name, s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Scheme != "https" && (u.Scheme != "http" || !local(u)) {
		return nil, fmt.Errorf("authzero: %s has to be an https address", name)
	}
	return u, nil
}

func parseIssuer(s string) (*url.URL, error) {
	u, err := parseAddress("the issuer", s)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" || strings.HasSuffix(s, "/") {
		return nil, errors.New("authzero: the issuer is the address of the application without a slash at the end")
	}
	return u, nil
}

func httpClient(given *http.Client) *http.Client {
	c := http.Client{Timeout: requestTimeout}
	if given != nil {
		c = *given
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func send(c *http.Client, r *http.Request) (answer, error) {
	r.Header.Set("User-Agent", userAgent)
	r.Header.Set("Accept", "application/json")
	res, err := c.Do(r)
	if err != nil {
		return answer{}, fmt.Errorf("authzero: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return answer{}, fmt.Errorf("authzero: the answer of %s broke off: %w", r.URL.Host, err)
	}
	if len(body) > maxAnswer {
		return answer{}, fmt.Errorf("authzero: the answer of %s is too long", r.URL.Host)
	}
	return answer{res.StatusCode, res.Header, body}, nil
}

func fetch(ctx context.Context, c *http.Client, address string) (answer, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return answer{}, err
	}
	return send(c, r)
}

func clockOr(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now //nolint:forbidigo // the default of the option
	}
	return now
}

type gate chan struct{}

func newGate() gate { return make(gate, 1) }

func (g gate) enter(ctx context.Context) error {
	select {
	case g <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g gate) leave() { <-g }
