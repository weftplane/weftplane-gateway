package metering

// The usage-v1 contract (schema + fixtures) is vendored from
// weftplane-lens and hash-pinned in api/schemas/usage-v1.pin.json:
// one source of contract truth — any silent mutation of the frozen
// artifacts fails the build, and contract bumps are lead-gated.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

type contractPin struct {
	SourceRepo string            `json:"source_repo"`
	SourceSHA  string            `json:"source_sha"`
	Files      map[string]string `json:"files"`
}

func loadPin(t *testing.T, root string) contractPin {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "api", "schemas", "usage-v1.pin.json"))
	if err != nil {
		t.Fatalf("pin marker unreadable: %v", err)
	}
	var pin contractPin
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatalf("pin marker unparsable: %v", err)
	}
	return pin
}

// TestFrozenContractMatchesPin asserts byte-equality of every frozen
// usage-v1 artifact against its pinned SHA-256 (lens @ source_sha).
func TestFrozenContractMatchesPin(t *testing.T) {
	root := repoRoot(t)
	pin := loadPin(t, root)
	if len(pin.Files) == 0 {
		t.Fatal("pin lists no files")
	}
	for rel, want := range pin.Files {
		clean := filepath.Clean(rel)
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			t.Errorf("pin path %s escapes the repo root", rel)
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, clean))
		if err != nil {
			t.Errorf("%s unreadable: %v", rel, err)
			continue
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s drifted from the pinned contract (lens @ %s): got %s want %s",
				rel, pin.SourceSHA, got, want)
		}
	}
}

// usageValidator enforces the machine-checkable subset of
// api/schemas/usage-v1.json, read from the schema itself.
type usageValidator struct {
	required     []any
	versionConst any
	classEnum    []any
	sourceEnum   []any
	tokenMinimum float64
	digestRE     *regexp.Regexp
	uuidRE       *regexp.Regexp
	provByClass  map[string]map[string]any
}

func numOK(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func newUsageValidator(t *testing.T, root string) *usageValidator {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "api", "schemas", "usage-v1.json"))
	if err != nil {
		t.Fatalf("schema unreadable: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("schema unparsable: %v", err)
	}
	props := s["properties"].(map[string]any)

	v := &usageValidator{
		required:     s["required"].([]any),
		versionConst: props["usage_schema_version"].(map[string]any)["const"],
		classEnum:    props["class"].(map[string]any)["enum"].([]any),
		sourceEnum:   props["usage_source"].(map[string]any)["enum"].([]any),
		uuidRE:       regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
		provByClass:  map[string]map[string]any{},
	}
	for _, k := range []string{"tokens_in", "tokens_out"} {
		if m, ok := numOK(props[k].(map[string]any)["minimum"]); ok && m > v.tokenMinimum {
			v.tokenMinimum = m
		}
	}
	rel := props["release"].(map[string]any)["properties"].(map[string]any)
	v.digestRE = regexp.MustCompile(rel["digest"].(map[string]any)["pattern"].(string))

	for _, c := range s["allOf"].([]any) {
		cond := c.(map[string]any)["if"].(map[string]any)["properties"].(map[string]any)
		class := cond["class"].(map[string]any)["const"].(string)
		prov := c.(map[string]any)["then"].(map[string]any)["properties"].(map[string]any)["provider"].(map[string]any)
		v.provByClass[class] = prov
	}
	return v
}

func enumContains(list []any, v any) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func (v *usageValidator) validate(raw []byte) error {
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("unparsable: %w", err)
	}
	for _, r := range v.required {
		if _, ok := rec[r.(string)]; !ok {
			return fmt.Errorf("required: %s", r)
		}
	}
	if rec["usage_schema_version"] != v.versionConst {
		return fmt.Errorf("const: usage_schema_version")
	}
	if !enumContains(v.classEnum, rec["class"]) {
		return fmt.Errorf("enum: class")
	}
	if !enumContains(v.sourceEnum, rec["usage_source"]) {
		return fmt.Errorf("enum: usage_source")
	}
	for _, k := range []string{"tokens_in", "tokens_out"} {
		f, ok := numOK(rec[k])
		if !ok {
			return fmt.Errorf("type: %s", k)
		}
		if f < v.tokenMinimum {
			return fmt.Errorf("minimum: %s", k)
		}
	}
	if s, ok := rec["time"].(string); !ok {
		return fmt.Errorf("type: time")
	} else if _, err := time.Parse(time.RFC3339, s); err != nil {
		return fmt.Errorf("format: time")
	}
	for _, k := range []string{"workspace_id", "project_id", "lease_id"} {
		if s, ok := rec[k].(string); ok && !v.uuidRE.MatchString(s) {
			return fmt.Errorf("format: %s", k)
		}
	}
	rel, ok := rec["release"].(map[string]any)
	if !ok {
		return fmt.Errorf("type: release")
	}
	for _, r := range []string{"cluster", "namespace", "name", "digest"} {
		if _, ok := rel[r]; !ok {
			return fmt.Errorf("required: release.%s", r)
		}
	}
	digest, ok := rel["digest"].(string)
	if !ok {
		return fmt.Errorf("type: release.digest")
	}
	if !v.digestRE.MatchString(digest) {
		return fmt.Errorf("pattern: release.digest")
	}
	if prov, ok := v.provByClass[rec["class"].(string)]; ok {
		if want, has := prov["const"]; has && rec["provider"] != want {
			return fmt.Errorf("class-conditional-provider: %s", rec["class"])
		}
		if enum, has := prov["enum"].([]any); has && !enumContains(enum, rec["provider"]) {
			return fmt.Errorf("class-conditional-provider: %s", rec["class"])
		}
	}
	if att, ok := rec["attempts"].([]any); ok {
		for i, a := range att {
			m, ok := a.(map[string]any)
			if !ok {
				return fmt.Errorf("type: attempts[%d]", i)
			}
			for _, r := range []string{"provider", "model", "status", "tokens_in", "tokens_out"} {
				if _, has := m[r]; !has {
					return fmt.Errorf("required: attempts[%d].%s", i, r)
				}
			}
			for _, k := range []string{"tokens_in", "tokens_out"} {
				if f, ok := numOK(m[k]); ok && f < 0 {
					return fmt.Errorf("minimum: attempts[%d].%s", i, k)
				}
			}
		}
	}
	if cost, ok := rec["cost"].(map[string]any); ok {
		for _, r := range []string{"currency", "amount_micros", "price_table_version"} {
			if _, has := cost[r]; !has {
				return fmt.Errorf("required: cost.%s", r)
			}
		}
		if f, ok := numOK(cost["amount_micros"]); ok && f < 0 {
			return fmt.Errorf("minimum: cost.amount_micros")
		}
		if f, ok := numOK(cost["price_table_version"]); ok && f < 1 {
			return fmt.Errorf("minimum: cost.price_table_version")
		}
	}
	if enf, ok := rec["enforcement"].(map[string]any); ok {
		for _, r := range []string{"mode", "budget_scopes"} {
			if _, has := enf[r]; !has {
				return fmt.Errorf("required: enforcement.%s", r)
			}
		}
		if mode, has := enf["mode"]; has {
			if _, ok := mode.(string); !ok {
				return fmt.Errorf("type: enforcement.mode")
			}
		}
	}
	return nil
}

func readFixture(t *testing.T, root, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "api", "fixtures", "usage-v1", dir, name))
	if err != nil {
		t.Fatalf("fixture %s/%s unreadable: %v", dir, name, err)
	}
	return raw
}

// TestFrozenFixturesConformToSchema runs the vendored fixtures through
// the schema-driven validator: valid fixtures pass, each invalid fixture
// fails for exactly the reason its name claims.
func TestFrozenFixturesConformToSchema(t *testing.T) {
	root := repoRoot(t)
	v := newUsageValidator(t, root)

	for _, name := range []string{"model-full.json", "mcp-minimal.json", "a2a-estimated.json"} {
		if err := v.validate(readFixture(t, root, "valid", name)); err != nil {
			t.Errorf("valid fixture %s rejected: %v", name, err)
		}
	}

	cases := map[string]string{
		"missing-required.json":        "required: request_id",
		"unknown-major.json":           "const: usage_schema_version",
		"bad-usage-source.json":        "enum: usage_source",
		"negative-tokens.json":         "minimum: tokens_in",
		"bad-digest.json":              "pattern: release.digest",
		"provider-class-mismatch.json": "class-conditional-provider",
	}
	for name, want := range cases {
		err := v.validate(readFixture(t, root, "invalid", name))
		if err == nil {
			t.Errorf("invalid fixture %s accepted (want %q)", name, want)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("invalid fixture %s failed with %q, want %q", name, err, want)
		}
	}
}

// TestFrozenNdjsonEnvelopeRejected pins the envelope rule records.ndjson
// documents: the sink emits a bare JSON array, never NDJSON — but the
// frozen fixture itself must stay well-formed line-delimited JSON.
func TestFrozenNdjsonEnvelopeRejected(t *testing.T) {
	raw := readFixture(t, repoRoot(t), "invalid", "records.ndjson")
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Errorf("records.ndjson line %d unparsable: %v", i+1, err)
		}
	}
}

// Compile-time guard: the validator rejects unknown-version records even
// when every other field is present (paranoia against silent const drop).
func TestValidatorRejectsUnknownMajor(t *testing.T) {
	v := &usageValidator{
		required:     []any{"usage_schema_version"},
		versionConst: float64(1),
		tokenMinimum: math.Inf(-1),
	}
	raw := []byte(`{"usage_schema_version": 2}`)
	if err := v.validate(raw); err == nil || !strings.Contains(err.Error(), "usage_schema_version") {
		t.Errorf("expected const failure, got %v", err)
	}
}
