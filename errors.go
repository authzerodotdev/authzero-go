package authzero

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	CodeMissingToken      = "missing_token"
	CodeInvalidToken      = "invalid_token"
	CodeInvalidProof      = "invalid_dpop_proof"
	CodeInsufficientScope = "insufficient_scope"

	CodeTimestampTooOld = "timestamp_too_old"
	CodeTimestampTooNew = "timestamp_too_new"
	CodeBadSignature    = "bad_signature"
	CodeDuplicateID     = "duplicate_id"
)

type Refusal struct {
	Code   string
	Reason string
}

func (r *Refusal) Error() string { return "authzero: " + r.Code + ": " + r.Reason }

func refuse(code, reason string) error { return &Refusal{Code: code, Reason: reason} }

type Problem struct {
	Status     int
	Code       string
	Title      string
	Detail     string
	RetryAfter time.Duration
	Body       json.RawMessage
}

func (p *Problem) Error() string {
	return fmt.Sprintf("authzero: %d %s: %s", p.Status, p.Code, cmp.Or(p.Detail, p.Title, http.StatusText(p.Status)))
}

func problemOf(a answer) *Problem {
	var in struct {
		Code, Title, Detail, Error string
		Description                string `json:"error_description"`
		Problems                   []struct{ At, Message string }
	}
	p := &Problem{Status: a.status, Code: "unknown"}
	if json.Unmarshal(a.body, &in) == nil {
		p.Code, p.Title, p.Detail, p.Body = cmp.Or(in.Code, in.Error, p.Code), in.Title, cmp.Or(in.Detail, in.Description), a.body
		if p.Detail == "" {
			all := make([]string, len(in.Problems))
			for i, one := range in.Problems {
				all[i] = one.At + ": " + one.Message
			}
			p.Detail = strings.Join(all, "; ")
		}
	}
	if seconds, err := strconv.Atoi(a.header.Get("Retry-After")); err == nil && seconds > 0 {
		p.RetryAfter = time.Duration(seconds) * time.Second
	}
	return p
}
