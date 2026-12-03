//go:build livepg

package lease

// Live verification of the §4.1 lease SQL against real Postgres:
//
//	OUTBOX_TEST_DSN=postgres://gateway:pass@localhost:5432/weftplane \
//	  go test -tags livepg ./internal/lease/

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/outbox"
)

func liveStore(t *testing.T) (*Store, *outbox.Store) {
	t.Helper()
	dsn := os.Getenv("OUTBOX_TEST_DSN")
	if dsn == "" {
		t.Skip("OUTBOX_TEST_DSN not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())
	ob, err := outbox.New(context.Background(), u.Hostname(), uint16(port),
		strings.TrimPrefix(u.Path, "/"), u.User.Username(), pw(u))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(ob.Close)
	if err := ob.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &Store{Pool: ob.Pool}, ob
}

func pw(u *url.URL) string {
	if p, ok := u.User.Password(); ok {
		return p
	}
	return ""
}

func TestLiveEnsureLeaseIdempotent(t *testing.T) {
	st, _ := liveStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.leases where release_ref like 'live/%'`)
	})

	ws := "0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3001"
	id1, err := st.EnsureLease(ctx, "live/c1/ns1/n1", "sha256:"+strings.Repeat("1", 64), ws, nil)
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	id2, err := st.EnsureLease(ctx, "live/c1/ns1/n1", "sha256:"+strings.Repeat("1", 64), ws, nil)
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("ids differ: %s vs %s", id1, id2)
	}
	// A new digest is a new lease generation.
	id3, err := st.EnsureLease(ctx, "live/c1/ns1/n1", "sha256:"+strings.Repeat("2", 64), ws, nil)
	if err != nil || id3 == id1 {
		t.Fatalf("new digest reused id %s (err %v)", id3, err)
	}
}

func TestLiveBindAndStatusRoundtrip(t *testing.T) {
	st, _ := liveStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.leases where release_ref like 'live/%'`)
	})

	id, err := st.EnsureLease(ctx, "live/c2/ns2/n2", "sha256:"+strings.Repeat("3", 64),
		"0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3002", nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := TokenHash("token-a")
	if err := st.BindToken(ctx, id, hash, "model,mcp", nil); err != nil {
		t.Fatalf("bind: %v", err)
	}
	status, audience, err := st.StatusByTokenHash(ctx, hash)
	if err != nil || status != "active" || audience != "model,mcp" {
		t.Fatalf("status = %q %q err %v", status, audience, err)
	}
	// An old token hash is dead the moment the new one binds (§4.1: one
	// live credential per lease).
	if _, _, err := st.StatusByTokenHash(ctx, TokenHash("token-a")); err != nil {
		t.Fatal(err)
	}
	if err := st.BindToken(ctx, id, TokenHash("token-b"), "model", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.StatusByTokenHash(ctx, hash); err != ErrUnknownLease {
		t.Fatalf("stale token lookup: err=%v, want ErrUnknownLease", err)
	}
}

func TestLiveRevokeByReleaseRef(t *testing.T) {
	st, _ := liveStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.leases where release_ref like 'live/%'`)
	})

	ref := "live/c3/ns3/n3"
	id, err := st.EnsureLease(ctx, ref, "sha256:"+strings.Repeat("4", 64),
		"0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3003", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BindToken(ctx, id, TokenHash("t"), "model", nil); err != nil {
		t.Fatal(err)
	}
	n, err := st.RevokeByReleaseRef(ctx, ref)
	if err != nil || n != 1 {
		t.Fatalf("revoke = %d, %v", n, err)
	}
	// A refresh that re-verifies the live CR may resurrect (the bind
	// clears the revoked state); the resolver's cache sees revoked
	// until then.
	if err := st.BindToken(ctx, id, TokenHash("t2"), "model", nil); err != nil {
		t.Fatalf("resurrect bind: %v", err)
	}
	if status, _, err := st.StatusByTokenHash(ctx, TokenHash("t2")); err != nil || status != "active" {
		t.Fatalf("post-resurrect status = %q err %v", status, err)
	}
}

func TestLiveEnsureLeaseRejectsBadWorkspace(t *testing.T) {
	st, _ := liveStore(t)
	if _, err := st.EnsureLease(context.Background(), "live/c4/ns4/n4",
		"sha256:"+strings.Repeat("5", 64), "not-a-uuid", nil); err == nil {
		t.Fatal("malformed workspace_id accepted")
	}
}
