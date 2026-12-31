package authzero

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type tokenKey struct{}

func TokenFrom(ctx context.Context) (*Token, bool) {
	t, ok := ctx.Value(tokenKey{}).(*Token)
	return t, ok
}

func (v *Verifier) Protect(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t, err := v.VerifyRequest(r, scopes...)
			if err != nil {
				v.Refuse(w, r, err, scopes...)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey{}, t)))
		})
	}
}

func (v *Verifier) Refuse(w http.ResponseWriter, r *http.Request, err error, scopes ...string) {
	status, code := http.StatusServiceUnavailable, "temporarily_unavailable"
	var refused *Refusal
	if errors.As(err, &refused) {
		status, code = http.StatusUnauthorized, refused.Code
		if code == CodeInsufficientScope {
			status = http.StatusForbidden
		}
		w.Header().Set("WWW-Authenticate", v.challenge(r, code, scopes))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (v *Verifier) challenge(r *http.Request, code string, scopes []string) string {
	scheme, params := schemeBearer, []string{}
	if sent, _, _ := strings.Cut(r.Header.Get("Authorization"), " "); v.requires || code == CodeInvalidProof || strings.EqualFold(sent, schemeDPoP) {
		scheme, params = schemeDPoP, append(params, `algs="`+strings.Join(provedWith, " ")+`"`)
	}
	if code != CodeMissingToken {
		params = append(params, `error="`+code+`"`)
	}
	if len(scopes) > 0 {
		params = append(params, `scope="`+strings.Join(scopes, " ")+`"`)
	}
	params = append(params, `resource_metadata="`+v.origin.Scheme+"://"+v.origin.Host+v.MetadataPath()+`"`)
	return scheme + " " + strings.Join(params, ", ")
}

func (v *Verifier) MetadataPath() string {
	return "/.well-known/oauth-protected-resource" + strings.TrimSuffix(v.origin.EscapedPath(), "/")
}

func (v *Verifier) Metadata() http.Handler {
	document := struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported,omitempty"`
		Methods  []string `json:"bearer_methods_supported"`
		DPoP     bool     `json:"dpop_bound_access_tokens_required,omitempty"`
		Proofs   []string `json:"dpop_signing_alg_values_supported"`
	}{v.audience, []string{v.issuer.name}, v.scopes, []string{"header"}, v.requires, provedWith}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_ = json.NewEncoder(w).Encode(document)
	})
}
