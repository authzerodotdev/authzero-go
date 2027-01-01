package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/authzerodotdev/authzero-go"
)

type access interface {
	Authorize(r *http.Request, resource string) error
}

type door struct {
	project project
	access  access
	host    string
	pass    string
	to      *url.URL
	proxy   *httputil.ReverseProxy
}

func openDoor(ctx context.Context, p project, a access, transport *http.Transport) (*door, func(), error) {
	to, err := url.Parse(p.Application)
	if err != nil {
		return nil, nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	d := &door{project: p, access: a, host: listener.Addr().String(), pass: rand.Text(), to: to}
	plain := transport.Clone()
	plain.ForceAttemptHTTP2 = false
	plain.Protocols = new(http.Protocols)
	plain.Protocols.SetHTTP1(true)
	if plain.TLSClientConfig != nil {
		plain.TLSClientConfig.NextProtos = nil
	}
	d.proxy = &httputil.ReverseProxy{
		Rewrite:        func(*httputil.ProxyRequest) {},
		Transport:      plain,
		FlushInterval:  -1,
		ModifyResponse: func(r *http.Response) error { r.Header.Del("WWW-Authenticate"); return nil },
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			refuse(w, http.StatusBadGateway, "unreachable", "AuthZero could not be reached: "+err.Error())
		},
	}
	server := &http.Server{Handler: d, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	return d, func() { _ = server.Close(); <-done; plain.CloseIdleConnections() }, nil
}

func (d *door) environment() []string {
	var out []string
	for name, path := range d.project.Environment {
		out = append(out, name+"=http://"+d.host+"/"+d.pass+path)
	}
	return out
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	first, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if r.Host != d.host || r.Header.Get("Origin") != "" || subtle.ConstantTimeCompare([]byte(first), []byte(d.pass)) != 1 {
		refuse(w, http.StatusNotFound, "not_found", "there is nothing here")
		return
	}
	path := "/" + rest
	resource, ok := d.project.destination(path)
	if !ok {
		refuse(w, http.StatusForbidden, "not_in_project", "the project does not name this path")
		return
	}
	out := r.Clone(r.Context())
	address := *d.to
	address.RawQuery = r.URL.RawQuery
	plain, err := url.PathUnescape(path)
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request", "the path cannot be read")
		return
	}
	address.Path, address.RawPath = d.to.Path+plain, d.to.EscapedPath()+path
	out.URL, out.Host = &address, ""
	for _, name := range []string{"Authorization", "DPoP", "Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		out.Header.Del(name)
	}
	if err := d.access.Authorize(out, resource); err != nil {
		var problem *authzero.Problem
		var refusal *authzero.Refusal
		if errors.As(err, &refusal) || errors.As(err, &problem) && problem.Code == "invalid_grant" {
			refuse(w, http.StatusUnauthorized, "access_ended", "the access of this run has ended; start the program again")
			return
		}
		refuse(w, http.StatusBadGateway, "no_token", err.Error())
		return
	}
	d.proxy.ServeHTTP(w, out)
}

func refuse(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": fmt.Sprint("authzero run: ", description)})
}
