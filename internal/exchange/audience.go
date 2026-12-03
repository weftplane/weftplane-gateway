// Studio lease-audience classification (§5.5, OQ-studio-04): the
// exchange grants two audience classes — the release/session surface
// enum (model|mcp|a2a, minted under the weftplane-gateway: prefix) and
// the studio lease shapes minted verbatim. Issuance is class-scoped:
// the studio identity class mints exactly the two studio shapes; every
// other principal mints exactly the surface enum. No principal mints
// an arbitrary audience string.
package exchange

import (
	"strings"
)

// audienceKind classifies a requested audience.
type audienceKind int

const (
	audienceInvalid audienceKind = iota
	audienceSurface
	audienceStudio
)

// StudioRunPrefix scopes the per-run sandbox lease audience; the runId
// comes from the allocated sbx-* sandbox naming.
const studioRunPrefix = "wp:sbx:"

// StudioWorkspacePrefix scopes the studio/judge lease audience; the
// workspace is the C1 workspace UUID.
const studioWorkspacePrefix = "wp:studio:"

// DefaultStudioSAs is the studio identity class (§2.3 design-studio):
// the sa/studio principal. Entries take the peer-allowlist convention —
// "sa/<name>" (any namespace) or "ns/<ns>/sa/<name>" (pinned).
var DefaultStudioSAs = []string{"sa/studio"}

// Studio lease classes (§5.5) — the vocabulary the mint path and the
// 8443 data-path grant check (§5.10) share, so a claim satisfies a
// studio grant only under the exact validated grammar it minted under.
const (
	// StudioClassNone is not a studio audience: surface-audience claims
	// and anything unclassifiable. The grant check denies it.
	StudioClassNone = ""
	// StudioClassRun is the wp:sbx:{runId} per-run sandbox lease.
	StudioClassRun = "run"
	// StudioClassWorkspace is the wp:studio:{workspace} judge lease.
	StudioClassWorkspace = "workspace"
)

// StudioAudienceClass classifies a token aud claim value into its
// studio lease class (§5.5): StudioClassRun for wp:sbx:{runId},
// StudioClassWorkspace for wp:studio:{workspace}, StudioClassNone
// otherwise — including malformed shapes, which must never satisfy a
// studio grant.
func StudioAudienceClass(aud string) string {
	switch {
	case strings.HasPrefix(aud, studioRunPrefix) && validRunID(strings.TrimPrefix(aud, studioRunPrefix)):
		return StudioClassRun
	case strings.HasPrefix(aud, studioWorkspacePrefix) && validWorkspaceAudience(strings.TrimPrefix(aud, studioWorkspacePrefix)):
		return StudioClassWorkspace
	default:
		return StudioClassNone
	}
}

// classifyAudience resolves one requested audience to its class.
func classifyAudience(a string) (audienceKind, string) {
	switch a {
	case "model", "mcp", "a2a":
		return audienceSurface, a
	default:
		if StudioAudienceClass(a) != StudioClassNone {
			return audienceStudio, a
		}
		return audienceInvalid, a
	}
}

// studioRunID extracts the runId from a wp:sbx audience (pre-classified).
func studioRunID(a string) string { return strings.TrimPrefix(a, studioRunPrefix) }

// studioWorkspace extracts the workspace UUID from a wp:studio audience.
func studioWorkspace(a string) string { return strings.TrimPrefix(a, studioWorkspacePrefix) }

// validRunID bounds the runId to a DNS-label-safe shape: the runId
// becomes a namespace suffix (wp-sbx-{runId}) and a JWT aud claim, so
// anything beyond lowercase alphanumerics and inner hyphens is refused.
func validRunID(s string) bool {
	return validDNSLabelSafe(s) && len(s) <= 63
}

// validWorkspaceAudience requires the C1 workspace UUID shape: the
// session lease row attributes to it directly (workspace_id is a uuid
// column), so a non-UUID workspace cannot mint.
func validWorkspaceAudience(s string) bool {
	return isUUID(s)
}

// validDNSLabelSafe: one or more [a-z0-9] groups joined by single
// hyphens — no leading/trailing hyphen, no empty segments, no ":" or
// wildcard metacharacters that could smuggle a second audience.
func validDNSLabelSafe(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			// ok
		case c == '-':
			if i == 0 || i == len(s)-1 || s[i-1] == '-' {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isUUID checks the canonical 8-4-4-4-12 hex form (the same shape the
// lease store's uuid columns accept).
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return strings.ToLower(s) == s
}

// studioPrincipal reports whether the TokenReview-authenticated SA
// principal belongs to the studio identity class. Matching mirrors the
// 9443 peer allowlist: "sa/<name>" matches any namespace,
// "ns/<ns>/sa/<name>" is namespace-pinned.
func studioPrincipal(principal string, allowlist []string) bool {
	ref, ok := sessionRef(principal)
	if !ok {
		return false
	}
	// ref is "sa/<ns>/<name>".
	parts := strings.Split(ref, "/")
	if len(parts) != 3 {
		return false
	}
	ns, name := parts[1], parts[2]
	for _, entry := range allowlist {
		if entry == "sa/"+name {
			return true
		}
		if entry == "ns/"+ns+"/sa/"+name {
			return true
		}
	}
	return false
}

// validOriginToken bounds origin field charset (runId/graderId): the
// same DNS-label-safe rule as the runId — attribution strings ride
// token claims and metering, never free-form.
func validOriginToken(s string) bool {
	return validDNSLabelSafe(s) && len(s) <= 63
}
