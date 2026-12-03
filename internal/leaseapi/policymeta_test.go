package leaseapi

import (
	"context"
	"errors"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/policy"
)

func metaCache(t *testing.T, doc *policy.Document) *policy.Cache {
	t.Helper()
	return policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return doc, nil
	}))
}

func metaDoc() *policy.Document {
	return &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseRef:    "ns/name",
		ReleaseDigest: testDigest,
		WorkspaceID:   "01940000-0000-7000-8000-000000000001",
		ProjectID:     "01940000-0000-7000-8000-000000000002",
	}
}

func TestPolicyMetadataDerivesAttribution(t *testing.T) {
	ws, pj, err := PolicyMetadata{Cache: metaCache(t, metaDoc())}.LeaseMetadata(context.Background(), "c/ns/name", testDigest)
	if err != nil {
		t.Fatalf("lease metadata: %v", err)
	}
	if ws != "01940000-0000-7000-8000-000000000001" || pj != "01940000-0000-7000-8000-000000000002" {
		t.Fatalf("ws=%q pj=%q", ws, pj)
	}
}

func TestPolicyMetadataForeignReleaseRefRefuses(t *testing.T) {
	// Shared artifact pin: the cached doc names ANOTHER release — the
	// lease must be refused, not attributed across releases.
	doc := metaDoc()
	doc.ReleaseRef = "ns/other"
	_, _, err := (PolicyMetadata{Cache: metaCache(t, doc)}).LeaseMetadata(context.Background(), "c/ns/name", testDigest)
	if err == nil || errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("foreign releaseRef must refuse, got %v", err)
	}
	if _, _, err := (PolicyMetadata{Cache: metaCache(t, doc)}).LeaseMetadata(context.Background(), "badref", testDigest); err == nil {
		t.Fatal("unparseable lease ref must refuse")
	}
}

func TestPolicyMetadataAbsentWorkspaceFailsClosed(t *testing.T) {
	doc := metaDoc()
	doc.WorkspaceID = ""
	if _, _, err := (PolicyMetadata{Cache: metaCache(t, doc)}).LeaseMetadata(context.Background(), "c/ns/name", testDigest); !errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("absent workspace must fail closed, got %v", err)
	}
}

func TestPolicyMetadataNilCacheAndFetchFailureFailClosed(t *testing.T) {
	if _, _, err := (PolicyMetadata{}).LeaseMetadata(context.Background(), "c/ns/name", testDigest); !errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("nil cache must fail closed, got %v", err)
	}
	c := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return nil, errors.New("gate unreachable")
	}))
	if _, _, err := (PolicyMetadata{Cache: c}).LeaseMetadata(context.Background(), "c/ns/name", testDigest); !errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("fetch failure must fail closed, got %v", err)
	}
}
