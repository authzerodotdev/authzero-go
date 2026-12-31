package authzero

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	secretPrefix = "whsec_"
	publicPrefix = "whpk_"
	tolerance    = 5 * time.Minute
	remembered   = 73 * time.Hour
	maxDelivery  = 1 << 20
	minSecret    = 16
)

type WebhooksConfig struct {
	Keys       []string
	KeySet     string
	Seen       SeenStore
	HTTPClient *http.Client
	Now        func() time.Time
}

type Webhooks struct {
	secrets [][]byte
	public  []ed25519.PublicKey
	keys    *keySet
	seen    SeenStore
	now     func() time.Time
}

type Event struct {
	ID          string          `json:"id"`
	Source      string          `json:"source"`
	Type        string          `json:"type"`
	Subject     string          `json:"subject"`
	Time        time.Time       `json:"time"`
	Application string          `json:"applicationid"`
	Tenant      string          `json:"orgid"`
	Sequence    int64           `json:"sequence"`
	Data        json.RawMessage `json:"data"`
}

func NewWebhooks(cfg WebhooksConfig) (*Webhooks, error) {
	w := &Webhooks{seen: cfg.Seen, now: clockOr(cfg.Now)}
	for _, k := range cfg.Keys {
		encoded, public := strings.CutPrefix(k, publicPrefix)
		encoded, secret := strings.CutPrefix(encoded, secretPrefix)
		raw, err := base64.StdEncoding.DecodeString(encoded)
		switch {
		case err == nil && public && !secret && len(raw) == ed25519.PublicKeySize:
			w.public = append(w.public, raw)
		case err == nil && secret && !public && len(raw) >= minSecret:
			w.secrets = append(w.secrets, raw)
		default:
			return nil, errors.New("authzero: the key of a webhook begins with whsec_ or whpk_")
		}
	}
	if cfg.KeySet != "" {
		if _, err := parseAddress("the key set", cfg.KeySet); err != nil {
			return nil, err
		}
		w.keys = newKeySet(httpClient(cfg.HTTPClient), w.now, func(context.Context) (string, error) { return cfg.KeySet, nil })
	}
	if len(cfg.Keys) == 0 && w.keys == nil {
		return nil, errors.New("authzero: webhooks need a key or the address of a key set")
	}
	if w.seen == nil {
		w.seen = NewMemoryStore(w.now)
	}
	return w, nil
}

func seenID(id string) string { return "webhook:" + id }

func (w *Webhooks) Verify(ctx context.Context, h http.Header, body []byte) error {
	id, timestamp := h.Get("webhook-id"), h.Get("webhook-timestamp")
	seconds, err := strconv.ParseUint(timestamp, 10, 40)
	if err != nil || id == "" {
		return refuse(CodeBadSignature, "a header is missing")
	}
	now, sent := w.now(), int64(seconds)
	if sent < now.Add(-tolerance).Unix() {
		return refuse(CodeTimestampTooOld, "it was signed more than 5 minutes ago")
	}
	if sent > now.Add(tolerance).Unix() {
		return refuse(CodeTimestampTooNew, "it was signed in the future")
	}
	signed, err := w.signed(ctx, append([]byte(id+"."+timestamp+"."), body...), h.Get("webhook-signature"))
	if err != nil {
		return err
	}
	if !signed {
		return refuse(CodeBadSignature, "no signature fits a key")
	}
	fresh, err := w.seen.Add(ctx, seenID(id), now.Add(remembered))
	if err != nil {
		return err
	}
	if !fresh {
		return refuse(CodeDuplicateID, "it arrived before")
	}
	return nil
}

func (w *Webhooks) signed(ctx context.Context, message []byte, header string) (bool, error) {
	var asymmetric [][]byte
	for _, s := range strings.Fields(header) {
		version, encoded, _ := strings.Cut(s, ",")
		given, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || strings.ContainsAny(encoded, "\r\n") {
			continue
		}
		switch version {
		case "v1":
			for _, k := range w.secrets {
				m := hmac.New(sha256.New, k)
				m.Write(message)
				if hmac.Equal(given, m.Sum(nil)) {
					return true, nil
				}
			}
		case "v1a":
			if len(given) == ed25519.SignatureSize {
				asymmetric = append(asymmetric, given)
			}
		}
	}
	fits := func(k ed25519.PublicKey) bool {
		for _, s := range asymmetric {
			if ed25519.Verify(k, message, s) {
				return true
			}
		}
		return false
	}
	for _, k := range w.public {
		if fits(k) {
			return true, nil
		}
	}
	if w.keys == nil || len(asymmetric) == 0 {
		return false, nil
	}
	published := func(keys []jwk) bool {
		for _, k := range keys {
			public, err := k.public()
			if edwards, ok := public.(ed25519.PublicKey); err == nil && ok && (k.Use == "" || k.Use == "sig") && fits(edwards) {
				return true
			}
		}
		return false
	}
	keys, err := w.keys.get(ctx, published)
	return err == nil && published(keys), err
}

func (w *Webhooks) Handler(handle func(context.Context, Event) error) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.Header().Set("Allow", http.MethodPost)
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxDelivery))
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		rw.WriteHeader(w.handle(r.Context(), r.Header, body, handle))
	})
}

func (w *Webhooks) handle(ctx context.Context, h http.Header, body []byte, handle func(context.Context, Event) error) int {
	var refused *Refusal
	switch err := w.Verify(ctx, h, body); {
	case errors.As(err, &refused) && refused.Code == CodeDuplicateID:
		return http.StatusNoContent
	case errors.As(err, &refused):
		return http.StatusUnauthorized
	case err != nil:
		return http.StatusServiceUnavailable
	}
	done := false
	defer func() {
		if !done {
			_ = w.seen.Remove(context.WithoutCancel(ctx), seenID(h.Get("webhook-id")))
		}
	}()
	var e Event
	if json.Unmarshal(body, &e) != nil || handle(ctx, e) != nil {
		return http.StatusInternalServerError
	}
	done = true
	return http.StatusNoContent
}
