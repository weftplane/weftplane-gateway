// Package a2apeers resolves an allowlisted A2A peer identity to its
// gateway ingress endpoint from operator-configured records
// (WFP_A2A_PEERS). Unlisted peers fail closed.
package a2apeers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// Entry is one configured peer endpoint.
type Entry struct {
	Workspace string `json:"workspace"`
	Release   string `json:"release"`
	Digest    string `json:"digest"`
	URL       string `json:"url"`
	InCluster bool   `json:"inCluster,omitempty"`
}

// Static is a fixed peer registry implementing server.A2AResolver.
type Static struct {
	peers map[policy.A2APeer]target
}

type target struct {
	url       string
	inCluster bool
}

// Parse decodes the JSON array carried by WFP_A2A_PEERS. Empty input is an
// empty registry (deny every peer).
func Parse(raw string) (*Static, error) {
	if strings.TrimSpace(raw) == "" {
		return New(nil)
	}
	var entries []Entry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("a2apeers: decode: %w", err)
	}
	return New(entries)
}

// New validates and indexes the entries. Malformed endpoints fail startup
// rather than surfacing as per-request denials; an empty or root URL path
// is normalized to the Gateway's /v1/a2a endpoint.
func New(entries []Entry) (*Static, error) {
	s := &Static{peers: make(map[policy.A2APeer]target, len(entries))}
	for i, e := range entries {
		if e.Workspace == "" || e.Release == "" || e.Digest == "" || e.URL == "" {
			return nil, fmt.Errorf("a2apeers: entry %d: workspace, release, digest and url are required", i)
		}
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("a2apeers: entry %d: url must be absolute http(s) without credentials", i)
		}
		if !e.InCluster && u.Scheme != "https" {
			return nil, fmt.Errorf("a2apeers: entry %d: non-in-cluster peer URLs are https-only", i)
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/v1/a2a"
		}
		key := policy.A2APeer{Workspace: e.Workspace, Release: e.Release, Digest: e.Digest}
		if _, dup := s.peers[key]; dup {
			return nil, fmt.Errorf("a2apeers: entry %d: duplicate peer %s/%s@%s", i, e.Workspace, e.Release, e.Digest)
		}
		s.peers[key] = target{url: u.String(), inCluster: e.InCluster}
	}
	return s, nil
}

// Resolve implements server.A2AResolver.
func (s *Static) Resolve(peer policy.A2APeer) (string, bool, error) {
	if s == nil {
		return "", false, errors.New("peer registry is not configured")
	}
	t, ok := s.peers[peer]
	if !ok {
		return "", false, fmt.Errorf("peer %s/%s@%s is not configured", peer.Workspace, peer.Release, peer.Digest)
	}
	return t.url, t.inCluster, nil
}
