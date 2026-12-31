package authzero

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const (
	proofMaxAge = time.Minute
	proofMaxID  = 200
)

var provedWith = []string{"ES256", "ES384", "RS256", "PS256", "EdDSA"}

func (v *Verifier) prove(ctx context.Context, proofs []string, method, path, token, thumbprint string) error {
	refused := func(reason string) error { return refuse(CodeInvalidProof, reason) }
	if len(proofs) != 1 {
		return refused("the request needs exactly one proof")
	}
	p, err := parseJWT(proofs[0])
	if err != nil {
		return refused(err.Error())
	}
	var key struct {
		jwk
		Private json.RawMessage `json:"d"`
		Secret  json.RawMessage `json:"k"`
		P       json.RawMessage `json:"p"`
		Q       json.RawMessage `json:"q"`
	}
	if !p.is(typProof) || json.Unmarshal(p.header.Key, &key) != nil || key.Private != nil || key.Secret != nil || key.P != nil || key.Q != nil {
		return refused("it is not a proof with a public key")
	}
	public, err := key.public()
	if err != nil {
		return refused(err.Error())
	}
	if err := p.verify(public, provedWith); err != nil {
		return refused(err.Error())
	}
	if subtle.ConstantTimeCompare([]byte(key.thumbprint()), []byte(thumbprint)) != 1 {
		return refused("the token is bound to another key")
	}
	var c struct {
		ID       string  `json:"jti"`
		Method   string  `json:"htm"`
		Address  string  `json:"htu"`
		Token    string  `json:"ath"`
		IssuedAt float64 `json:"iat"`
	}
	if json.Unmarshal(p.payload, &c) != nil {
		return refused("the claims cannot be read")
	}
	now, at := v.now(), moment(c.IssuedAt)
	switch {
	case c.Method != method:
		return refused("the proof is for another method")
	case !v.sameAddress(c.Address, path):
		return refused("the proof is for another address")
	case c.IssuedAt <= 0 || c.IssuedAt > latest || now.Sub(at) > proofMaxAge || at.Sub(now) > proofMaxAge:
		return refused("the proof is too old or too new")
	case subtle.ConstantTimeCompare([]byte(c.Token), []byte(hash64([]byte(token)))) != 1:
		return refused("the proof is for another token")
	case c.ID == "" || len(c.ID) > proofMaxID:
		return refused("the proof has no usable ID")
	}
	fresh, err := v.proofs.Add(ctx, "proof:"+hash64([]byte(thumbprint+" "+c.ID)), at.Add(proofMaxAge+time.Second))
	if err != nil {
		return err
	}
	if !fresh {
		return refused("the proof was used before")
	}
	return nil
}

func (v *Verifier) sameAddress(proved, path string) bool {
	u, err := url.Parse(proved)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return normal(u, u.EscapedPath()) == normal(v.origin, path)
}

func normal(u *url.URL, path string) string {
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, map[string]string{"https": ":443", "http": ":80"}[scheme])
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}
