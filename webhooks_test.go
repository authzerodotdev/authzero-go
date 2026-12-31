package authzero

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sender struct {
	secret  []byte
	private ed25519.PrivateKey
}

func newSender(t *testing.T) sender {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sender{[]byte("a secret of enough bytes"), private}
}

func (s sender) secretKey() string { return "whsec_" + base64.StdEncoding.EncodeToString(s.secret) }
func (s sender) publicKey() string {
	return "whpk_" + base64.StdEncoding.EncodeToString(s.private.Public().(ed25519.PublicKey))
}

func (s sender) delivery(id string, at time.Time, body string) http.Header {
	timestamp := strconv.FormatInt(at.Unix(), 10)
	message := []byte(id + "." + timestamp + "." + body)
	m := hmac.New(sha256.New, s.secret)
	m.Write(message)
	enc := base64.StdEncoding.EncodeToString
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", timestamp)
	h.Set("webhook-signature", "v2,AAAA v1,"+enc(m.Sum(nil))+" v1a,"+enc(ed25519.Sign(s.private, message)))
	return h
}

const delivered = `{"id":"e1","type":"io.authzero.user.created.v1","subject":"user-1","applicationid":"t1","sequence":7,"data":{"email":"person@example.com"}}`

func TestDeliveriesAreVerified(t *testing.T) {
	s, stranger := newSender(t), newSender(t)
	stranger.secret = []byte("another secret of enough bytes")
	at := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return at }
	for name, key := range map[string]string{"a secret": s.secretKey(), "a public key": s.publicKey()} {
		w, err := NewWebhooks(WebhooksConfig{Keys: []string{stranger.secretKey(), stranger.publicKey(), key}, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		other, err := NewWebhooks(WebhooksConfig{Keys: []string{stranger.secretKey(), stranger.publicKey()}, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		check := func(w *Webhooks, h http.Header, body string) string {
			return codeOf(w.Verify(t.Context(), h, []byte(body)))
		}
		changed := s.delivery("e2", at, delivered)
		changed.Set("webhook-id", "e3")
		empty := s.delivery("e2", at, delivered)
		empty.Del("webhook-signature")
		signed := s.delivery("e2", at, delivered)
		signed.Set("webhook-timestamp", "+"+signed.Get("webhook-timestamp"))
		for _, c := range []struct{ name, got, want string }{
			{"a changed body", check(w, s.delivery("e1", at, delivered), delivered+" "), CodeBadSignature},
			{"another ID", check(w, changed, delivered), CodeBadSignature},
			{"no signature", check(w, empty, delivered), CodeBadSignature},
			{"a time with a sign", check(w, signed, delivered), CodeBadSignature},
			{"no headers", check(w, http.Header{}, delivered), CodeBadSignature},
			{"another key", check(other, s.delivery("e1", at, delivered), delivered), CodeBadSignature},
			{"too old", check(w, s.delivery("e1", at.Add(-6*time.Minute), delivered), delivered), CodeTimestampTooOld},
			{"too new", check(w, s.delivery("e1", at.Add(6*time.Minute), delivered), delivered), CodeTimestampTooNew},
			{"good", check(w, s.delivery("e1", at.Add(-4*time.Minute), delivered), delivered), ""},
			{"again", check(w, s.delivery("e1", at, delivered), delivered), CodeDuplicateID},
			{"the next one", check(w, s.delivery("e2", at, delivered), delivered), ""},
		} {
			if c.got != c.want {
				t.Errorf("%s, %s: %q, want %q", name, c.name, c.got, c.want)
			}
		}
	}
	for _, key := range []string{"", "whsec_", "whsec_YWJj", "whsk_AAAA", "whpk_AAAA", "whpk_whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32)), s.publicKey()[5:]} {
		if _, err := NewWebhooks(WebhooksConfig{Keys: []string{key}}); err == nil {
			t.Errorf("the key %q is accepted", key)
		}
	}
	if _, err := NewWebhooks(WebhooksConfig{}); err == nil {
		t.Error("no key at all")
	}
	if _, err := NewWebhooks(WebhooksConfig{KeySet: "http://example.com/keys"}); err == nil {
		t.Error("a key set over http")
	}
}

func TestPublishedKeysNeedNoChangeAfterARotation(t *testing.T) {
	first, second := newSender(t), newSender(t)
	at, loads, down := time.Unix(1_800_000_000, 0), 0, false
	published := []sender{first}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loads++
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		set := []jwk{}
		for _, s := range published {
			set = append(set, jwk{Type: "OKP", Curve: "Ed25519", Use: "sig", X: raw64.EncodeToString(s.private.Public().(ed25519.PublicKey))})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	defer keys.Close()
	w, err := NewWebhooks(WebhooksConfig{KeySet: keys.URL, Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	check := func(s sender, want string, wantLoads int) {
		t.Helper()
		n++
		if got := codeOf(w.Verify(t.Context(), s.delivery(strconv.Itoa(n), at, delivered), []byte(delivered))); got != want || loads != wantLoads {
			t.Errorf("%q after %d loads, want %q after %d", got, loads, want, wantLoads)
		}
	}
	check(first, "", 1)
	check(first, "", 1)
	published = []sender{second, first}
	at = at.Add(keysInterval)
	check(second, "", 2)
	check(first, "", 2)
	check(newSender(t), CodeBadSignature, 2)
	down = true
	at = at.Add(keysFresh)
	check(second, "", 3)
	at = at.Add(keysUsable)
	if err := w.Verify(t.Context(), second.delivery("late", at, delivered), []byte(delivered)); err == nil || codeOf(err) == CodeBadSignature {
		t.Errorf("keys of an hour ago: %v", err)
	}
}

func TestAHandlerOfDeliveries(t *testing.T) {
	s, at := newSender(t), time.Unix(1_800_000_000, 0)
	w, err := NewWebhooks(WebhooksConfig{Keys: []string{s.publicKey()}, Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	var got []Event
	fails := true
	h := w.Handler(func(_ context.Context, e Event) error {
		if fails {
			return errors.New("the database is away")
		}
		got = append(got, e)
		return nil
	})
	post := func(id, sent, body string) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader([]byte(body)))
		r.Header = s.delivery(id, at, sent)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	if code := post("e1", delivered, delivered); code != http.StatusInternalServerError {
		t.Errorf("%d for an event that was not handled", code)
	}
	fails = false
	if a, b := post("e1", delivered, delivered), post("e1", delivered, delivered); a != http.StatusNoContent || b != http.StatusNoContent || len(got) != 1 {
		t.Errorf("%d %d, handled %d times", a, b, len(got))
	}
	if got[0].ID != "e1" || got[0].Type != "io.authzero.user.created.v1" || got[0].Application != "t1" || got[0].Sequence != 7 || string(got[0].Data) != `{"email":"person@example.com"}` {
		t.Errorf("%+v", got[0])
	}
	if code := post("e2", delivered, delivered+" "); code != http.StatusUnauthorized {
		t.Errorf("%d for a forged event", code)
	}
	long := strings.Repeat(" ", maxDelivery+1)
	if code := post("e3", long, long); code != http.StatusBadRequest {
		t.Errorf("%d for a delivery that is too long", code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("%d for GET", rec.Code)
	}
	func() {
		defer func() { _ = recover() }()
		_ = w.handle(t.Context(), s.delivery("e4", at, delivered), []byte(delivered), func(context.Context, Event) error { panic("broken") })
	}()
	if code := post("e4", delivered, delivered); code != http.StatusNoContent || len(got) != 2 {
		t.Errorf("%d after a handler that broke", code)
	}
}
