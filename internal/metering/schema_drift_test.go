package metering

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestRecordMatchesUsageV1Schema is the frozen-contract drift guard:
// metering.Record's marshaled shape must stay field-for-field identical
// to api/schemas/usage-v1.json (the C9 contract Lens ingests — C8 may
// not rename a json tag or add a field unilaterally). Stdlib only.
func TestRecordMatchesUsageV1Schema(t *testing.T) {
	raw, err := os.ReadFile("../../api/schemas/usage-v1.json")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("parse schema: %v", err)
	}

	// All fields populated so omitempty members still marshal.
	rec := Record{
		UsageSchemaVersion: UsageSchemaVersion,
		Time:               time.Now().UTC(),
		RequestID:          "r",
		TraceID:            "t",
		Class:              ClassModel,
		WorkspaceID:        "w",
		ProjectID:          "p",
		Release:            ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: "sha256:d"},
		LeaseID:            "l",
		Provider:           "openai",
		Model:              "m",
		Region:             "r",
		TokensIn:           1,
		TokensOut:          1,
		CacheReadTokens:    1,
		CacheWriteTokens:   1,
		UsageSource:        "provider-reported",
		Attempts:           []Attempt{{Provider: "p", Model: "m", Status: "ok", TokensIn: 1, TokensOut: 1, ProviderRequestID: "x", LatencyMS: int64ptr(1)}},
		Cost:               &Cost{Currency: "USD", AmountMicros: 1, PriceTableVersion: 1},
		Enforcement:        Enforcement{Mode: "gateway", BudgetScopes: []string{"s"}, Failover: true, RateLimited: true},
	}
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var emitted map[string]any
	if err := json.Unmarshal(body, &emitted); err != nil {
		t.Fatal(err)
	}

	for k := range emitted {
		if _, ok := schema.Properties[k]; !ok {
			t.Errorf("Record emits %q which usage-v1.json does not define (contract drift — update both together)", k)
		}
	}
	for _, req := range schema.Required {
		if _, ok := emitted[req]; !ok {
			t.Errorf("usage-v1.json requires %q but the marshaled Record omits it", req)
		}
	}

	// Release must carry all four attribution keys (S5 exit: per-release
	// spend attribution rides end to end).
	var relSchema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(schema.Properties["release"], &relSchema); err != nil {
		t.Fatal(err)
	}
	relBody, err := json.Marshal(rec.Release)
	if err != nil {
		t.Fatal(err)
	}
	var relOut map[string]any
	if err := json.Unmarshal(relBody, &relOut); err != nil {
		t.Fatal(err)
	}
	for _, req := range relSchema.Required {
		if _, ok := relOut[req]; !ok {
			t.Errorf("release.%s required by the schema but not emitted", req)
		}
	}
}

func int64ptr(v int64) *int64 { return &v }
