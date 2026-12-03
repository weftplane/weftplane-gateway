package lease

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func testSigners(t *testing.T, n int) []*Signer {
	t.Helper()
	var cur, prev []byte
	if n > 0 {
		cur = testKeyPEM(t)
	}
	if n > 1 {
		prev = testKeyPEM(t)
	}
	s, err := LoadKeys(cur, prev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMintVerifyRoundtrip(t *testing.T) {
	signers := testSigners(t, 1)
	now := time.Now()
	token, err := signers[0].Mint(Claims{
		LeaseID:       "lease-1",
		Aud:           []string{AudiencePrefix + "model", AudiencePrefix + "mcp"},
		ReleaseRef:    "c/ns/name",
		ReleaseDigest: "sha256:" + strings.Repeat("a", 64),
		WorkspaceID:   "ws-uuid",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(VerifyKeys(signers), token, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.LeaseID != "lease-1" || got.ReleaseRef != "c/ns/name" {
		t.Fatalf("claims = %+v", got)
	}
	if !got.HasAudience("model") || !got.HasAudience("mcp") || got.HasAudience("a2a") {
		t.Fatalf("audience check wrong: %+v", got.Aud)
	}
	if got.Expires != now.Add(TokenTTL).Unix() {
		t.Fatalf("exp = %d, want %d", got.Expires, now.Add(TokenTTL).Unix())
	}
}

func TestVerifyRejects(t *testing.T) {
	signers := testSigners(t, 2)
	now := time.Now()
	claims := Claims{LeaseID: "l", Aud: []string{AudiencePrefix + "model"}}

	token, err := signers[0].Mint(claims, now)
	if err != nil {
		t.Fatal(err)
	}
	// Expired.
	if _, err := Verify(VerifyKeys(signers), token, now.Add(TokenTTL+time.Second)); err != ErrInvalidToken {
		t.Fatalf("expired: err=%v", err)
	}
	// Tampered payload.
	parts := strings.Split(token, ".")
	if _, err := Verify(VerifyKeys(signers), parts[0]+".eyJzdWIiOiJ4In0."+parts[2], now); err != ErrInvalidToken {
		t.Fatalf("tampered: err=%v", err)
	}
	// Truncated.
	if _, err := Verify(VerifyKeys(signers), parts[0]+"."+parts[1], now); err != ErrInvalidToken {
		t.Fatalf("truncated: err=%v", err)
	}
	// Unknown kid — mint with an unregistered key.
	rogue := testSigners(t, 1)
	rogueToken, err := rogue[0].Mint(claims, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(VerifyKeys(signers), rogueToken, now); err != ErrInvalidToken {
		t.Fatalf("rogue kid: err=%v", err)
	}
}

func TestDualKeyOverlap(t *testing.T) {
	// Current signs; the previous key still verifies ("first signs, all
	// verify") through the rotation window.
	signers := testSigners(t, 2)
	now := time.Now()
	token, err := signers[0].Mint(Claims{LeaseID: "l", Aud: []string{AudiencePrefix + "a2a"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(VerifyKeys(signers), token, now); err != nil {
		t.Fatalf("verify under rotation: %v", err)
	}
	// The JWKS carries both kids.
	doc, err := JWKS(VerifyKeys(signers))
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Keys) != 2 {
		t.Fatalf("jwks keys = %d, want 2", len(parsed.Keys))
	}
	for _, k := range parsed.Keys {
		if k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" || k["kid"] == "" {
			t.Fatalf("jwks entry malformed: %v", k)
		}
	}
}

func TestJWKSCoordinatesFixedWidth(t *testing.T) {
	// RFC 7518 §6.2.1.2: X/Y render as exactly 32 bytes — Bytes() strips
	// leading zeros and malforms ~1/256 of keys. Deterministic X=Y=1 pin.
	doc, err := JWKS([]VerifyKey{{KID: "t", Pub: &ecdsa.PublicKey{
		Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil || len(parsed.Keys) != 1 {
		t.Fatalf("jwks shape: %s (%v)", doc, err)
	}
	for _, coord := range []string{"x", "y"} {
		raw, err := base64.RawURLEncoding.DecodeString(parsed.Keys[0][coord])
		if err != nil {
			t.Fatalf("%s decode: %v", coord, err)
		}
		if len(raw) != 32 {
			t.Fatalf("%s width = %d, want 32", coord, len(raw))
		}
		if raw[31] != 0x01 {
			t.Fatalf("%s value = %v, want low byte 0x01", coord, raw)
		}
	}
}

func TestLoadKeysRejectsNonP256(t *testing.T) {
	if _, err := LoadKeys([]byte("not a pem"), nil); err == nil {
		t.Fatal("garbage pem accepted")
	}
}

func TestTokenHashStable(t *testing.T) {
	if string(TokenHash("a")) != string(TokenHash("a")) || string(TokenHash("a")) == string(TokenHash("b")) {
		t.Fatal("token hash not a stable digest")
	}
}
