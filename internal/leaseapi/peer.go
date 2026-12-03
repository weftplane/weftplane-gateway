package leaseapi

import (
	"context"
	"crypto/x509"
	"net/http"
	"strings"
)

// peerKey stashes the mTLS peer's SPIFFE identities for the RPC handler
// (connect interceptors are transport-agnostic and never see *http.Request).
type peerKey struct{}

// peerIDs returns the identities observed on the request (empty when
// no verified client certificate was presented).
func peerIDs(ctx context.Context) []string {
	ids, _ := ctx.Value(peerKey{}).([]string)
	return ids
}

// withPeerID extracts verified SPIFFE IDs from the TLS peer chain and
// wraps the connect handler. Identities take the canonical form
// ns/<namespace>/sa/<name>; an unverifiable or absent peer yields an
// empty list — the service denies (fail closed), never panics.
func withPeerID(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ids []string
		if r.TLS != nil {
			for _, chain := range r.TLS.VerifiedChains {
				if len(chain) == 0 {
					continue
				}
				ids = append(ids, spiffeIDs(chain[0])...)
			}
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, ids)))
	})
}

// spiffeIDs renders the leaf certificate's URI SANs as canonical
// ns/<ns>/sa/<name> entries. The trust domain is not matched here — the
// verified chain already pins it to the internal CA; the allowlist
// matches on namespace/service-account segments only.
func spiffeIDs(cert *x509.Certificate) []string {
	var out []string
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) == 4 && parts[0] == "ns" && parts[2] == "sa" {
			out = append(out, strings.Join(parts, "/"))
		}
	}
	return out
}

// peerAllowed reports whether any observed identity matches the
// allowlist. An entry "sa/<name>" matches any namespace; "ns/<ns>/sa/<name>"
// is namespace-pinned. An empty allowlist denies everything.
func peerAllowed(allowed []string, ids []string) bool {
	if len(allowed) == 0 || len(ids) == 0 {
		return false
	}
	for _, a := range allowed {
		for _, id := range ids {
			if a == id {
				return true
			}
			if strings.HasPrefix(a, "sa/") {
				parts := strings.Split(id, "/")
				if len(parts) == 4 && "sa/"+parts[3] == a {
					return true
				}
			}
		}
	}
	return false
}

// PeerIDs extracts the verified mTLS SPIFFE identities from a request —
// the exported seam for the 9443 admin surface (lease revocation,
// budget close), matching withPeerID's semantics exactly.
func PeerIDs(r *http.Request) []string {
	var ids []string
	if r.TLS != nil {
		for _, chain := range r.TLS.VerifiedChains {
			if len(chain) == 0 {
				continue
			}
			ids = append(ids, spiffeIDs(chain[0])...)
		}
	}
	return ids
}

// PeerAllowed is the exported form of peerAllowed (same allowlist
// convention) for surfaces outside the connect handler stack.
func PeerAllowed(allowed []string, ids []string) bool { return peerAllowed(allowed, ids) }
