package authzero

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"time"
)

const (
	assertionType     = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	assertionLifetime = time.Minute
)

var errPrivateKey = errors.New("authzero: the private key has to be a PEM file or a JWK with an EC P-256 or P-384, Ed25519 or RSA key of at least 2048 bits")

type Credential struct {
	secret string
	key    *signingKey
}

func ClientSecret(secret string) Credential { return Credential{secret: secret} }

func PrivateKey(pemOrJWK []byte) (Credential, error) {
	k, err := parsePrivateKey(pemOrJWK)
	if err != nil {
		return Credential{}, err
	}
	return Credential{key: k}, nil
}

func (Credential) String() string   { return "authzero.Credential" }
func (Credential) GoString() string { return "authzero.Credential" }

func (c Credential) missing() bool { return c.secret == "" && c.key == nil }

func (c Credential) authenticate(form url.Values, clientID, issuer string, now time.Time) (func(*http.Request), error) {
	if c.missing() {
		form.Set("client_id", clientID)
		return func(*http.Request) {}, nil
	}
	if c.key == nil {
		return func(r *http.Request) { r.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(c.secret)) }, nil
	}
	assertion, err := c.key.sign(header{Type: "JWT", KeyID: c.key.id}, map[string]any{
		"iss": clientID, "sub": clientID, "aud": issuer, "jti": rand.Text(), "iat": now.Unix(), "exp": now.Add(assertionLifetime).Unix(),
	})
	form.Set("client_id", clientID)
	form.Set("client_assertion_type", assertionType)
	form.Set("client_assertion", assertion)
	return func(*http.Request) {}, err
}

type signingKey struct {
	signer    crypto.Signer
	id        string
	algorithm string
	public    jwk
}

func newSigningKey(k any, id string) (*signingKey, error) {
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		algorithm := map[elliptic.Curve]string{elliptic.P256(): "ES256", elliptic.P384(): "ES384"}[k.Curve]
		point, err := k.PublicKey.Bytes()
		if err != nil || algorithm == "" {
			return nil, errPrivateKey
		}
		size := len(point) / 2
		return &signingKey{k, id, algorithm, jwk{
			Type: "EC", Curve: k.Curve.Params().Name, X: raw64.EncodeToString(point[1 : 1+size]), Y: raw64.EncodeToString(point[1+size:]),
		}}, nil
	case ed25519.PrivateKey:
		return &signingKey{k, id, "EdDSA", jwk{Type: "OKP", Curve: "Ed25519", X: raw64.EncodeToString(k.Public().(ed25519.PublicKey))}}, nil
	case *rsa.PrivateKey:
		if k.N.BitLen() >= minRSABits {
			return &signingKey{k, id, "RS256", jwk{Type: "RSA", N: raw64.EncodeToString(k.N.Bytes()), E: raw64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}, nil
		}
	}
	return nil, errPrivateKey
}

func freshKey() (*signingKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newSigningKey(k, "")
}

func parsePrivateKey(raw []byte) (*signingKey, error) {
	if block, _ := pem.Decode(raw); block != nil {
		return parseBlock(block)
	}
	var in struct {
		jwk
		D string `json:"d"`
		P string `json:"p"`
		Q string `json:"q"`
	}
	if json.Unmarshal(raw, &in) != nil || in.D == "" {
		return nil, errPrivateKey
	}
	public, err := in.public()
	if err != nil {
		return nil, errPrivateKey
	}
	var parts [3][]byte
	for i, s := range []string{in.D, in.P, in.Q} {
		if parts[i], err = raw64.DecodeString(s); err != nil {
			return nil, errPrivateKey
		}
	}
	switch public := public.(type) {
	case *ecdsa.PublicKey:
		if k, err := ecdsa.ParseRawPrivateKey(public.Curve, parts[0]); err == nil && k.PublicKey.Equal(public) {
			return newSigningKey(k, in.ID)
		}
	case ed25519.PublicKey:
		if len(parts[0]) != ed25519.SeedSize {
			return nil, errPrivateKey
		}
		if k := ed25519.NewKeyFromSeed(parts[0]); public.Equal(k.Public()) {
			return newSigningKey(k, in.ID)
		}
	case *rsa.PublicKey:
		k := &rsa.PrivateKey{PublicKey: *public, D: new(big.Int).SetBytes(parts[0]), Primes: []*big.Int{new(big.Int).SetBytes(parts[1]), new(big.Int).SetBytes(parts[2])}}
		if k.Validate() == nil {
			k.Precompute()
			return newSigningKey(k, in.ID)
		}
	}
	return nil, errPrivateKey
}

func parseBlock(block *pem.Block) (*signingKey, error) {
	var k any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, errPrivateKey
	}
	return newSigningKey(k, "")
}

func (k *signingKey) sign(h header, claims map[string]any) (string, error) {
	h.Algorithm = k.algorithm
	head, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	message := raw64.EncodeToString(head) + "." + raw64.EncodeToString(payload)
	a := algorithms[k.algorithm]
	signature, err := a.sign(k.signer, a.digest(message))
	if err != nil {
		return "", err
	}
	return message + "." + raw64.EncodeToString(signature), nil
}

func (k *signingKey) proof(method string, u *url.URL, token string, now time.Time) (string, error) {
	public, err := json.Marshal(k.public)
	if err != nil {
		return "", err
	}
	claims := map[string]any{"htm": method, "htu": u.Scheme + "://" + u.Host + u.EscapedPath(), "jti": rand.Text(), "iat": now.Unix()}
	if token != "" {
		claims["ath"] = hash64([]byte(token))
	}
	return k.sign(header{Type: "dpop+jwt", Key: public}, claims)
}
