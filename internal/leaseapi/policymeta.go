package leaseapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// PolicyMetadata is the MetadataSource over the compiled policy
// document: attribution rides the wfpolicy/v1
// workspace_id/project_id fields Gate compiles. An absent workspace
// fails closed — refresh never mints an unattributed lease, and a
// project is optional (NULL in gateway.leases).
type PolicyMetadata struct {
	Cache *policy.Cache
}

// LeaseMetadata implements MetadataSource. The served doc must belong
// to THIS release: Gate's compile key is the artifact pin, which is
// not CR-unique — two AgentReleases referencing one image share a pin,
// so the cached doc may name a different release. A ref mismatch
// refuses rather than attributing across releases (the gate omits
// workspace_id on ambiguous pins; this closes the remaining cases).
func (p PolicyMetadata) LeaseMetadata(ctx context.Context, releaseRef, releaseDigest string) (workspaceID, projectID string, err error) {
	if p.Cache == nil {
		return "", "", policy.ErrUnavailable
	}
	doc, err := p.Cache.Get(ctx, releaseDigest)
	if err != nil {
		return "", "", err
	}
	ref, ok := releaseName(releaseRef)
	if !ok || ref != doc.ReleaseRef {
		return "", "", fmt.Errorf("policy: document releaseRef %q does not match lease %q", doc.ReleaseRef, releaseRef)
	}
	if doc.WorkspaceID == "" {
		return "", "", policy.ErrUnavailable
	}
	return doc.WorkspaceID, doc.ProjectID, nil
}

// releaseName strips the leading cluster segment from the lease's
// release ref ("cluster/ns/name" — the resolver's shape); Gate's
// compiled doc carries the 2-segment "ns/name".
func releaseName(ref string) (string, bool) {
	cluster, rest, ok := strings.Cut(ref, "/")
	if !ok || cluster == "" {
		return "", false
	}
	ns, name, ok := strings.Cut(rest, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return "", false
	}
	return ns + "/" + name, true
}
