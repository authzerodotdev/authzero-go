package authzero

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
)

const (
	maxToken   = 16 << 10
	minRSABits = 2048
)

var (
	raw64       = base64.RawURLEncoding.Strict()
	errNoJWT    = errors.New("it is not a signed JWT")
	errKey      = errors.New("the key does not fit")
	errAlgo     = errors.New("the algorithm is not allowed")
	errSigned   = errors.New("the signature is not valid")
	errCritical = errors.New("the header asks for something unknown")
)

type jwk struct {
	Type      string `json:"kty"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	Y         string `json:"y,omitempty"`
	N         string `json:"n,omitempty"`
	E         string `json:"e,omitempty"`
	ID        string `json:"kid,omitempty"`
	Use       string `json:"use,omitempty"`
	Algorithm string `json:"alg,omitempty"`
}

var curves = map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}

func (k jwk) public() (crypto.PublicKey, error) {
	part := func(s string) []byte {
		b, err := raw64.DecodeString(s)
		if err != nil {
			return nil
		}
		return b
	}
	switch k.Type {
	case "EC":
		curve, x, y := curves[k.Curve], part(k.X), part(k.Y)
		if curve == nil {
			return nil, errKey
		}
		if size := (curve.Params().BitSize + 7) / 8; len(x) != size || len(y) != size {
			return nil, errKey
		}
		return ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
	case "OKP":
		if x := part(k.X); k.Curve == "Ed25519" && len(x) == ed25519.PublicKeySize {
			return ed25519.PublicKey(x), nil
		}
	case "RSA":
		n, e := new(big.Int).SetBytes(part(k.N)), new(big.Int).SetBytes(part(k.E))
		if n.BitLen() >= minRSABits && e.IsInt64() && e.Int64() > 2 && e.Int64() < 1<<31 {
			return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
		}
	}
	return nil, errKey
}

func (k jwk) thumbprint() string {
	members := map[string]string{"kty": k.Type}
	switch k.Type {
	case "EC":
		members["crv"], members["x"], members["y"] = k.Curve, k.X, k.Y
	case "OKP":
		members["crv"], members["x"] = k.Curve, k.X
	case "RSA":
		members["n"], members["e"] = k.N, k.E
	}
	b, _ := json.Marshal(members)
	return hash64(b)
}

func hash64(b []byte) string {
	sum := sha256.Sum256(b)
	return raw64.EncodeToString(sum[:])
}

type algorithm struct {
	hash  crypto.Hash
	check func(key crypto.PublicKey, digest, signature []byte) bool
	sign  func(key crypto.Signer, digest []byte) ([]byte, error)
}

func withCurve(curve elliptic.Curve, hash crypto.Hash) algorithm {
	size := (curve.Params().BitSize + 7) / 8
	return algorithm{
		hash: hash,
		check: func(key crypto.PublicKey, digest, signature []byte) bool {
			k, ok := key.(*ecdsa.PublicKey)
			return ok && k.Curve == curve && len(signature) == 2*size &&
				ecdsa.Verify(k, digest, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
		},
		sign: func(key crypto.Signer, digest []byte) ([]byte, error) {
			k, ok := key.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errKey
			}
			r, s, err := ecdsa.Sign(rand.Reader, k, digest)
			if err != nil {
				return nil, err
			}
			out := make([]byte, 2*size)
			r.FillBytes(out[:size])
			s.FillBytes(out[size:])
			return out, nil
		},
	}
}

var pss = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

var algorithms = map[string]algorithm{
	"ES256": withCurve(elliptic.P256(), crypto.SHA256),
	"ES384": withCurve(elliptic.P384(), crypto.SHA384),
	"RS256": {
		hash: crypto.SHA256,
		check: func(key crypto.PublicKey, digest, signature []byte) bool {
			k, ok := key.(*rsa.PublicKey)
			return ok && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, signature) == nil
		},
		sign: func(key crypto.Signer, digest []byte) ([]byte, error) {
			return key.Sign(rand.Reader, digest, crypto.SHA256)
		},
	},
	"PS256": {
		hash: crypto.SHA256,
		check: func(key crypto.PublicKey, digest, signature []byte) bool {
			k, ok := key.(*rsa.PublicKey)
			return ok && rsa.VerifyPSS(k, crypto.SHA256, digest, signature, pss) == nil
		},
		sign: func(key crypto.Signer, digest []byte) ([]byte, error) {
			return key.Sign(rand.Reader, digest, pss)
		},
	},
	"EdDSA": {
		check: func(key crypto.PublicKey, message, signature []byte) bool {
			k, ok := key.(ed25519.PublicKey)
			return ok && ed25519.Verify(k, message, signature)
		},
		sign: func(key crypto.Signer, message []byte) ([]byte, error) {
			return key.Sign(rand.Reader, message, crypto.Hash(0))
		},
	},
}

func (a algorithm) digest(message string) []byte {
	if a.hash == 0 {
		return []byte(message)
	}
	h := a.hash.New()
	h.Write([]byte(message))
	return h.Sum(nil)
}

type header struct {
	Algorithm string          `json:"alg"`
	Type      string          `json:"typ,omitempty"`
	KeyID     string          `json:"kid,omitempty"`
	Key       json.RawMessage `json:"jwk,omitempty"`
	Critical  json.RawMessage `json:"crit,omitempty"`
}

type jwt struct {
	header    header
	payload   []byte
	signed    string
	signature []byte
}

func isJWT(token string) bool { return strings.Count(token, ".") == 2 }

func parseJWT(token string) (jwt, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > maxToken || strings.ContainsAny(token, "\r\n") {
		return jwt{}, errNoJWT
	}
	var decoded [3][]byte
	for i, p := range parts {
		b, err := raw64.DecodeString(p)
		if err != nil {
			return jwt{}, errNoJWT
		}
		decoded[i] = b
	}
	t := jwt{payload: decoded[1], signature: decoded[2], signed: parts[0] + "." + parts[1]}
	if json.Unmarshal(decoded[0], &t.header) != nil {
		return jwt{}, errNoJWT
	}
	if t.header.Critical != nil {
		return jwt{}, errCritical
	}
	return t, nil
}

func (t jwt) is(typ string) bool {
	return strings.TrimPrefix(strings.ToLower(t.header.Type), "application/") == typ
}

func (t jwt) verify(key crypto.PublicKey, allowed []string) error {
	a, known := algorithms[t.header.Algorithm]
	if !known || !slices.Contains(allowed, t.header.Algorithm) {
		return errAlgo
	}
	if !a.check(key, a.digest(t.signed), t.signature) {
		return errSigned
	}
	return nil
}
