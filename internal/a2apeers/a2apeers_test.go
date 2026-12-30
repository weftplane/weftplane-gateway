package a2apeers

import (
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/policy"
)

func TestParseResolvesConfiguredPeer(t *testing.T) {
	s, err := Parse(`[{"workspace":"ws2","release":"rel2","digest":"sha256:abc","url":"https://peer.example:8443","inCluster":false},{"workspace":"ws3","release":"rel3","digest":"sha256:def","url":"http://peer.ws3.svc:8443/","inCluster":true},{"workspace":"ws4","release":"rel4","digest":"sha256:ghi","url":"https://peer.example:8443/a2a/custom","inCluster":false}]`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	url, inCluster, err := s.Resolve(policy.A2APeer{Workspace: "ws2", Release: "rel2", Digest: "sha256:abc"})
	if err != nil || url != "https://peer.example:8443/v1/a2a" || inCluster {
		t.Errorf("resolve external = (%q, %v, %v)", url, inCluster, err)
	}
	url, inCluster, err = s.Resolve(policy.A2APeer{Workspace: "ws3", Release: "rel3", Digest: "sha256:def"})
	if err != nil || url != "http://peer.ws3.svc:8443/v1/a2a" || !inCluster {
		t.Errorf("resolve in-cluster = (%q, %v, %v)", url, inCluster, err)
	}
	url, inCluster, err = s.Resolve(policy.A2APeer{Workspace: "ws4", Release: "rel4", Digest: "sha256:ghi"})
	if err != nil || url != "https://peer.example:8443/a2a/custom" || inCluster {
		t.Errorf("resolve explicit path = (%q, %v, %v)", url, inCluster, err)
	}
}

func TestResolveUnknownPeerDenied(t *testing.T) {
	s, err := Parse(`[]`)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Resolve(policy.A2APeer{Workspace: "ws", Release: "r", Digest: "sha256:x"}); err == nil {
		t.Error("unconfigured peer resolved")
	}
	var nilStatic *Static
	if _, _, err := nilStatic.Resolve(policy.A2APeer{}); err == nil {
		t.Error("nil registry resolved")
	}
}

func TestNewRejectsMalformedEntries(t *testing.T) {
	cases := []struct {
		name    string
		entries []Entry
	}{
		{"missing fields", []Entry{{Workspace: "ws"}}},
		{"relative url", []Entry{{Workspace: "w", Release: "r", Digest: "d", URL: "/peer"}}},
		{"plaintext non-cluster", []Entry{{Workspace: "w", Release: "r", Digest: "d", URL: "http://peer.example"}}},
		{"credentials", []Entry{{Workspace: "w", Release: "r", Digest: "d", URL: "https://u:p@peer.example", InCluster: false}}},
		{"duplicate", []Entry{
			{Workspace: "w", Release: "r", Digest: "d", URL: "https://peer.example"},
			{Workspace: "w", Release: "r", Digest: "d", URL: "https://peer2.example"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.entries); err == nil {
				t.Errorf("New(%+v) succeeded", tc.entries)
			}
		})
	}
	if _, err := Parse("not-json"); err == nil {
		t.Error("malformed JSON accepted")
	}
}
