package policyrpclient

import (
	"testing"

	gatev1connect "github.com/weftplane/weftplane-gateway/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// TestGateWireContract is the vendoring tripwire: the constants the
// client rides must stay exactly what Gate serves (weftplane-gate
// internal/gatev1 @ the vendored revision), and the document schema
// must stay the version policy.Validate binds. Regenerating either
// side out of contract fails here before any deployment does.
func TestGateWireContract(t *testing.T) {
	if gatev1connect.RuntimePolicyServiceName != "weftplane.gate.v1.RuntimePolicyService" {
		t.Fatalf("service name drifted: %q", gatev1connect.RuntimePolicyServiceName)
	}
	if gatev1connect.RuntimePolicyServiceGetProcedure != "/weftplane.gate.v1.RuntimePolicyService/Get" {
		t.Fatalf("procedure drifted: %q", gatev1connect.RuntimePolicyServiceGetProcedure)
	}
	if policy.SchemaVersion != "wfpolicy/v1" {
		t.Fatalf("document schema drifted: %q", policy.SchemaVersion)
	}
	if gatev1connect.RuntimePolicyServiceName == "" || gatev1connect.RuntimePolicyServiceGetProcedure == "" {
		t.Fatal("empty contract constants")
	}
}
