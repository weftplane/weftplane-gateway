package releases

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func cr(t *testing.T, ns, name, digest string, terminating bool) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{
			"artifact": map[string]any{"digest": digest},
		},
	}}
	u.SetGroupVersionKind(agentReleaseKind)
	u.SetNamespace(ns)
	u.SetName(name)
	if terminating {
		u.SetDeletionTimestamp(&metav1.Time{Time: time.Now()})
	}
	return u
}

var digestA = "sha256:" + strings.Repeat("a", 64)

func TestDigestForVerifiesRefAndDigest(t *testing.T) {
	c := &Cache{clusterName: "dev", digests: map[string]string{}, dead: map[string]bool{}}
	c.synced.Store(true)
	c.upsert(cr(t, "team-a", "writer", digestA, false))

	if d, live := c.DigestFor("dev/team-a/writer"); !live || d != digestA {
		t.Fatalf("DigestFor = %q, %v", d, live)
	}
	// Wrong cluster segment never verifies — the informer observes only
	// this cluster's CRs.
	if _, live := c.DigestFor("other/team-a/writer"); live {
		t.Fatal("cross-cluster ref verified")
	}
	// Malformed refs never verify.
	for _, ref := range []string{"dev/team-a", "", "dev/team-a/writer/extra"} {
		if _, live := c.DigestFor(ref); live {
			t.Fatalf("ref %q verified", ref)
		}
	}
	// A different name is not live.
	if _, live := c.DigestFor("dev/team-a/other"); live {
		t.Fatal("unknown release verified")
	}
}

func TestDigestForDeniesBeforeSync(t *testing.T) {
	c := &Cache{clusterName: "dev", digests: map[string]string{}, dead: map[string]bool{}}
	c.upsert(cr(t, "ns", "n", digestA, false))
	if _, live := c.DigestFor("dev/ns/n"); live {
		t.Fatal("unsynced cache verified a digest")
	}
}

func TestTerminalObservationRevokes(t *testing.T) {
	var revoked []string
	c := &Cache{clusterName: "dev", digests: map[string]string{}, dead: map[string]bool{},
		onRevoke: func(ref string) { revoked = append(revoked, ref) }}
	c.synced.Store(true)
	c.upsert(cr(t, "ns", "n", digestA, false))

	// Deletion timestamp → dead + revoke, even though the object may
	// persist behind a finalizer.
	c.upsert(cr(t, "ns", "n", digestA, true))
	if _, live := c.DigestFor("dev/ns/n"); live {
		t.Fatal("terminating release verified")
	}
	if len(revoked) != 1 || revoked[0] != "dev/ns/n" {
		t.Fatalf("revoked = %v", revoked)
	}

	// Watch delete → same treatment.
	c.remove(cr(t, "ns", "n", digestA, false))
	if _, live := c.DigestFor("dev/ns/n"); live {
		t.Fatal("deleted release verified")
	}
	if len(revoked) != 2 {
		t.Fatalf("revoked after delete = %d", len(revoked))
	}
}

func TestDigestUpdateReplaces(t *testing.T) {
	c := &Cache{clusterName: "dev", digests: map[string]string{}, dead: map[string]bool{}}
	c.synced.Store(true)
	digestB := "sha256:" + strings.Repeat("b", 64)
	c.upsert(cr(t, "ns", "n", digestA, false))
	c.upsert(cr(t, "ns", "n", digestB, false)) // new generation
	if d, live := c.DigestFor("dev/ns/n"); !live || d != digestB {
		t.Fatalf("DigestFor = %q, %v", d, live)
	}
}

func TestResurrectOnRedeploy(t *testing.T) {
	c := &Cache{clusterName: "dev", digests: map[string]string{}, dead: map[string]bool{}}
	c.synced.Store(true)
	c.upsert(cr(t, "ns", "n", digestA, true)) // terminating
	c.upsert(cr(t, "ns", "n", digestA, false))
	if _, live := c.DigestFor("dev/ns/n"); !live {
		t.Fatal("redeployed release stayed dead")
	}
}
