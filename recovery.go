package main

import (
	"crypto/rand"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RULE-04, RULE-05: one temporary pause per credential. Never persist the
// hostname, modify subscriptions or put a timer into a cached rule set.
type siteRecovery struct {
	pauses sync.Map // credential ID -> sitePause
	now    func() time.Time
}

const recoveryDuration = 10 * time.Minute

type sitePause struct {
	host, id string
	until    time.Time
}

type recoveryState struct {
	Host    string `json:"host"`
	ID      string `json:"id"`
	Seconds int    `json:"seconds"`
}

func (s *siteRecovery) current(credential string) (sitePause, time.Duration) {
	value, ok := s.pauses.Load(credential)
	if !ok {
		return sitePause{}, 0
	}
	p := value.(sitePause)
	// Check on every lookup, even if the expiry timer hasn't run yet.
	remaining := p.until.Sub(s.now())
	if remaining <= 0 {
		s.pauses.CompareAndDelete(credential, p)
		return sitePause{}, 0
	}
	return p, remaining
}

func (s *siteRecovery) active(credential, host string) bool {
	if credential == "" {
		return false
	}
	p, left := s.current(credential)
	return left > 0 && strings.EqualFold(p.host, strings.TrimSuffix(host, "."))
}

// The portal sends only the ASCII hostname, including punycode for IDNs.
var recoveryHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (s *siteRecovery) handle(w http.ResponseWriter, r *http.Request, credential string) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct{ Host, ID string }
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost, http.MethodDelete:
		if readJSON(w, r, &req) != nil {
			writeJSON(w, 400, errorResponse{"invalid request body"})
			return
		}
		req.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Host)), ".")
		if len(req.Host) > 253 || !recoveryHostname.MatchString(req.Host) {
			writeJSON(w, 400, errorResponse{"invalid hostname"})
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, 405, errorResponse{"unsupported method"})
		return
	}
	p, left := s.current(credential)
	switch r.Method {
	case http.MethodPost:
		p = sitePause{req.Host, rand.Text(), s.now().Add(recoveryDuration)}
		if _, loaded := s.pauses.LoadOrStore(credential, p); loaded {
			writeJSON(w, 409, errorResponse{"a pause is already active"})
			return
		}
		left = recoveryDuration
		time.AfterFunc(left, func() { s.pauses.CompareAndDelete(credential, p) })
	case http.MethodDelete:
		// An old tab cannot end a newer pause, even on the same host.
		if p.host != req.Host || p.id != req.ID || !s.pauses.CompareAndDelete(credential, p) {
			writeJSON(w, 409, errorResponse{"the pause has changed"})
			return
		}
		p, left = sitePause{}, 0
	}
	writeJSON(w, http.StatusOK, recoveryState{p.host, p.id, int((left + time.Second - 1) / time.Second)})
}

// protectRecoveryCache prevents reuse after undo or expiry. Keep an existing
// effective no-store policy verbatim, including multiple field lines. Otherwise replace
// sharing and freshness directives while retaining unrelated restrictions.
func protectRecoveryCache(h http.Header) {
	var noStore, mustUnderstand bool
	directives := []string{"private", "no-store"}
	for _, field := range h.Values("Cache-Control") {
		for field != "" {
			var part string
			part, field = nextCacheDirective(field)
			name, _, _ := strings.Cut(part, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store":
				noStore = noStore || strings.EqualFold(part, "no-store")
			case "must-understand":
				mustUnderstand = true
			case "", "private", "public", "max-age", "s-maxage":
			default:
				directives = append(directives, part)
			}
		}
	}
	// RFC 9111 §5.2.2.3 allows caches that implement must-understand
	// to ignore no-store. Check all field lines before trusting it.
	if noStore && !mustUnderstand {
		return
	}
	h.Set("Cache-Control", strings.Join(directives, ", "))
}

// A quoted extension value or field-name list may contain commas and
// escaped quotes. Only a comma outside quotes separates directives.
func nextCacheDirective(field string) (string, string) {
	quoted := false
	for i := 0; i < len(field); i++ {
		switch field[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				return strings.TrimSpace(field[:i]), field[i+1:]
			}
		}
	}
	return strings.TrimSpace(field), ""
}
