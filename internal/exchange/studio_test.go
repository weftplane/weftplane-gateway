package exchange

// Studio run-lease profile tests (§5.5, OQ-studio-04): audience shapes,
// class-scoped issuance, origin attribution, per-run lease generations.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/lease"
)

const studioSA = "system:serviceaccount:studio:studio"

const testWorkspace = "01940000-0000-7000-8000-000000000001"

func TestExchangeStudioRunLease(t *testing.T) {
	// The run lease: aud wp:sbx:{runId} verbatim, per-run lease
	// generation, no origin claims (the run mint carries none).
	reviews := &fakeReviews{authenticated: true, username: studioSA}
	svc, _, reg := service(t, func(c *Config) {
		c.TokenReviews = reviews
		c.Tenancy = fakeTenancy{ws: testWorkspace}
	})
	res, err := svc.Exchange(context.Background(), saToken, []string{"wp:sbx:8f3ac2"}, nil)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if reviews.last == nil {
		t.Fatal("token not reviewed")
	}
	claims, err := lease.Verify(lease.VerifyKeys(svc.cfg.Signers), res.Token, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	if len(claims.Aud) != 1 || claims.Aud[0] != "wp:sbx:8f3ac2" {
		t.Fatalf("aud = %v, want verbatim wp:sbx audience", claims.Aud)
	}
	if claims.ReleaseDigest != "run:8f3ac2" {
		t.Fatalf("digest = %q, want run generation", claims.ReleaseDigest)
	}
	if claims.RunID != "8f3ac2" || claims.GraderID != "" {
		t.Fatalf("origin claims = %q/%q, want the run's own attribution", claims.RunID, claims.GraderID)
	}
	if _, ok := reg.leases["sa/studio/studio|run:8f3ac2"]; !ok {
		t.Fatalf("lease generations = %v", reg.leases)
	}
}

func TestExchangeStudioRunLeaseAttributionFallsBackToTenancy(t *testing.T) {
	// A run-lease-only request carries no workspace audience;
	// attribution rides the tenancy source when wired, fails closed
	// otherwise (the lease row's workspace_id is never declared).
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
		c.Tenancy = fakeTenancy{ws: testWorkspace}
	})
	if _, err := svc.Exchange(context.Background(), saToken, []string{"wp:sbx:8f3ac2"}, nil); err != nil {
		t.Fatalf("exchange with tenancy: %v", err)
	}
	svc2, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
	})
	_, err := svc2.Exchange(context.Background(), saToken, []string{"wp:sbx:8f3ac2"}, nil)
	wantErr(t, err, 503, "attribution-unavailable")
}

func TestExchangeStudioJudgeLease(t *testing.T) {
	// The judge lease: aud wp:studio:{workspace} (self-contained
	// attribution) + origin {runId, graderId} — claims and generation.
	svc, _, reg := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
	})
	res, err := svc.Exchange(context.Background(), saToken,
		[]string{"wp:studio:" + testWorkspace},
		&Origin{RunID: "8f3ac2", GraderID: "llm-judge"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	claims, err := lease.Verify(lease.VerifyKeys(svc.cfg.Signers), res.Token, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	if len(claims.Aud) != 1 || claims.Aud[0] != "wp:studio:"+testWorkspace {
		t.Fatalf("aud = %v", claims.Aud)
	}
	if claims.WorkspaceID != testWorkspace {
		t.Fatalf("ws = %q, want the audience workspace", claims.WorkspaceID)
	}
	if claims.RunID != "8f3ac2" || claims.GraderID != "llm-judge" {
		t.Fatalf("origin claims = %q/%q", claims.RunID, claims.GraderID)
	}
	if claims.ReleaseDigest != "run:8f3ac2/grader:llm-judge" {
		t.Fatalf("digest = %q, want judge generation", claims.ReleaseDigest)
	}
	// The judge lease must not collapse into the run lease generation.
	if _, ok := reg.leases["sa/studio/studio|run:8f3ac2"]; ok {
		t.Fatal("judge lease collapsed into the run lease generation")
	}
}

func TestExchangeRunAndJudgeLeasesAreDistinctGenerations(t *testing.T) {
	// Two exchanges per run: the second must not clobber the first's
	// token slot (at most one live token per lease row).
	svc, _, reg := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
		c.Tenancy = fakeTenancy{ws: testWorkspace}
	})
	if _, err := svc.Exchange(context.Background(), saToken, []string{"wp:sbx:8f3ac2"}, nil); err != nil {
		t.Fatalf("run lease: %v", err)
	}
	if _, err := svc.Exchange(context.Background(), saToken, []string{"wp:studio:" + testWorkspace}, &Origin{RunID: "8f3ac2", GraderID: "llm-judge"}); err != nil {
		t.Fatalf("judge lease: %v", err)
	}
	if len(reg.leases) != 2 {
		t.Fatalf("lease generations = %v, want two", reg.leases)
	}
}

func TestExchangeStudioClassPolicy(t *testing.T) {
	// Scoped issuance: studio audiences are studio-class only; the
	// studio class mints exactly the studio shapes; origin is
	// studio-class only.
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
		c.Tenancy = fakeTenancy{ws: testWorkspace}
	})
	_, err := svc.Exchange(context.Background(), saToken, []string{"wp:sbx:8f3ac2"}, nil)
	wantErr(t, err, 403, "audience-not-mintable")
	_, err = svc.Exchange(context.Background(), saToken, []string{"model"}, &Origin{RunID: "8f3ac2"})
	wantErr(t, err, 403, "origin-not-allowed")

	svc2, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
	})
	_, err = svc2.Exchange(context.Background(), saToken, []string{"model", "mcp"}, nil)
	wantErr(t, err, 403, "audience-not-mintable")
}

func TestExchangeStudioRequestValidation(t *testing.T) {
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: studioSA}
	})
	cases := []struct {
		name      string
		audiences []string
		origin    *Origin
	}{
		{"mixed classes", []string{"model", "wp:sbx:8f3ac2"}, nil},
		{"bad run id", []string{"wp:sbx:Bad_ID"}, nil},
		{"empty run id", []string{"wp:sbx:"}, nil},
		{"leading hyphen run id", []string{"wp:sbx:-x"}, nil},
		{"double hyphen run id", []string{"wp:sbx:a--b"}, nil},
		{"bad workspace", []string{"wp:studio:not-a-uuid"}, nil},
		{"origin without runId", []string{"wp:studio:" + testWorkspace}, &Origin{GraderID: "g"}},
		{"origin runId mismatch", []string{"wp:sbx:8f3ac2"}, &Origin{RunID: "bbbbbb"}},
		{"grader on run lease", []string{"wp:sbx:8f3ac2"}, &Origin{RunID: "8f3ac2", GraderID: "llm-judge"}},
		{"bad grader id", []string{"wp:studio:" + testWorkspace}, &Origin{RunID: "8f3ac2", GraderID: "bad id"}},
	}
	for _, tc := range cases {
		_, err := svc.Exchange(context.Background(), saToken, tc.audiences, tc.origin)
		if err == nil {
			t.Fatalf("%s: want 400", tc.name)
		}
		wantErr(t, err, 400, "bad-request")
	}
}

func TestExchangeOriginOptionalBackwardCompat(t *testing.T) {
	// Absent origin on the surface path: identical behavior — nil is
	// wire-backward compatible (§5.5 ratified mechanism).
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
		c.Tenancy = fakeTenancy{ws: testWorkspace}
	})
	res, err := svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if res.Audiences[0] != "model" {
		t.Fatalf("audiences = %v", res.Audiences)
	}
}

func TestStudioAudienceClass(t *testing.T) {
	// The grant check (§5.10) shares this grammar: only validated shapes
	// classify; malformed shapes and prefixed claims must never satisfy
	// a studio grant.
	if got := StudioAudienceClass("wp:sbx:8f3ac2"); got != StudioClassRun {
		t.Errorf("run shape = %q", got)
	}
	if got := StudioAudienceClass("wp:studio:" + testWorkspace); got != StudioClassWorkspace {
		t.Errorf("workspace shape = %q", got)
	}
	for _, aud := range []string{
		"wp:sbx:NOT_A_RUN", "wp:sbx:", "wp:studio:nope",
		"model", "mcp", "a2a",
		lease.AudiencePrefix + "model", lease.AudiencePrefix + "wp:sbx:8f3ac2",
		"", "wp:other:x", "WP:SBX:8F3AC2",
	} {
		if got := StudioAudienceClass(aud); got != StudioClassNone {
			t.Errorf("audience %q classified %q, want none", aud, got)
		}
	}
}

func TestStudioPrincipalAllowlist(t *testing.T) {
	if !studioPrincipal(studioSA, []string{"sa/studio"}) {
		t.Fatal("sa/studio principal not matched")
	}
	if !studioPrincipal("system:serviceaccount:other:studio", []string{"sa/studio"}) {
		t.Fatal("any-namespace match failed")
	}
	if !studioPrincipal(studioSA, []string{"ns/studio/sa/studio"}) {
		t.Fatal("pinned match failed")
	}
	if studioPrincipal(studioSA, []string{"ns/other/sa/studio"}) {
		t.Fatal("wrong-namespace pin matched")
	}
	if studioPrincipal(studioSA, []string{"sa/operator"}) {
		t.Fatal("wrong name matched")
	}
	if studioPrincipal("alice", []string{"sa/studio"}) {
		t.Fatal("non-SA matched")
	}
}

// AuthenticateStudio is the budget register surface's credential check
// (§5.5): TokenReview for the gateway audience, then the studio
// identity-class gate — the same distinct per-credential-kind problems
// as Exchange.
func TestAuthenticateStudio(t *testing.T) {
	// The studio class authenticates and names its principal.
	reviews := &fakeReviews{authenticated: true, username: studioSA}
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = reviews
	})
	p, err := svc.AuthenticateStudio(context.Background(), saToken)
	if err != nil {
		t.Fatalf("studio credential refused: %v", err)
	}
	if p != studioSA {
		t.Fatalf("principal = %q, want %q", p, studioSA)
	}
	if reviews.last == nil {
		t.Fatal("token not reviewed")
	}

	// An authenticated SA outside the studio class is refused with its
	// own slug — never a lease-invalid conflation.
	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:other:operator"}
	})
	_, err = svc.AuthenticateStudio(context.Background(), saToken)
	wantErr(t, err, http.StatusForbidden, "studio-class-required")

	// An unauthenticated credential is lease-invalid.
	svc, _, _ = service(t, nil)
	_, err = svc.AuthenticateStudio(context.Background(), saToken)
	wantErr(t, err, http.StatusUnauthorized, "lease-invalid")

	// A TokenReview API failure is not an authentication verdict.
	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{err: errors.New("apiserver down")}
	})
	_, err = svc.AuthenticateStudio(context.Background(), saToken)
	wantErr(t, err, http.StatusServiceUnavailable, "token-review-unavailable")

	// Non-JWT (core service-principal) keeps the distinct fail-closed
	// stub; an empty credential is a bad request.
	svc, _, _ = service(t, nil)
	_, err = svc.AuthenticateStudio(context.Background(), "wfp-core-credential-12345")
	wantErr(t, err, http.StatusNotImplemented, "core-credential-unsupported")
	_, err = svc.AuthenticateStudio(context.Background(), "  ")
	wantErr(t, err, http.StatusBadRequest, "bad-request")
}
