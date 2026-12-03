package server

import (
	"net"
	"sync"
	"time"
)

// defaultExchangeRPM is the per-source token-exchange budget. The
// endpoint is unauthenticated by design (the credential is the authn)
// and every live attempt costs one TokenReview API call — without a
// bound it is a kube-apiserver amplification vector.
const defaultExchangeRPM = 10

// exchangeLimiter is a fixed-window per-source limiter for the exchange
// surface. Keys are RemoteAddr hosts — never client-asserted headers
// (X-Forwarded-For is spoofable; trusting it would let a flood both
// evade the limit and grow the key set). Safe for concurrent use.
type exchangeLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string]windowHits
}

type windowHits struct {
	start time.Time
	n     int
}

func newExchangeLimiter(limit int) *exchangeLimiter {
	if limit <= 0 {
		limit = defaultExchangeRPM
	}
	return &exchangeLimiter{limit: limit, window: time.Minute, hits: map[string]windowHits{}}
}

// Allow consumes one attempt for key; false = over budget this window.
func (l *exchangeLimiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 8192 {
		// Bounded memory against source spoofing (many hosts behind one
		// socket): expired windows are reclaimed when the map runs hot.
		for k, h := range l.hits {
			if now.Sub(h.start) >= l.window {
				delete(l.hits, k)
			}
		}
	}
	h, ok := l.hits[key]
	if !ok || now.Sub(h.start) >= l.window {
		l.hits[key] = windowHits{start: now, n: 1}
		return true
	}
	h.n++
	l.hits[key] = h
	return h.n <= l.limit
}

// sourceHost extracts the rate-limit key from RemoteAddr.
func sourceHost(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
