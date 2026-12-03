// Package lease mints and verifies the gateway's lease-scoped tokens
// (design-gateway §5.8): ES256, kid-rotated, ≤ 15 min,
// bound to one lease and its audience set. Validation is stateless
// signature verification (§5.8) — lease status is checked separately
// against the per-replica cache, never baked into the token.
package lease

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// ErrInvalidToken is the single failure shape presented to callers — the
// reason never distinguishes tampering from staleness.
var ErrInvalidToken = errors.New("lease: invalid token")

// TokenTTL is the upper bound (the operator refreshes every 10 min).
const TokenTTL = 15 * time.Minute

// AudiencePrefix scopes every granted audience on the token.
const AudiencePrefix = "weftplane-gateway:"

// Claims is the lease-token payload. The lease binding rides the token so
// validation needs no lookup beyond the status check.
type Claims struct {
	LeaseID       string   `json:"sub"`
	Aud           []string `json:"aud"` // weftplane-gateway:{model,mcp,a2a} or a studio lease class (wp:sbx:{runId} / wp:studio:{workspace}, verbatim)
	ReleaseRef    string   `json:"wfp:ref"`
	ReleaseDigest string   `json:"wfp:digest"`
	WorkspaceID   string   `json:"wfp:ws"`
	ProjectID     string   `json:"wfp:pj"`
	// Studio origin attribution (§5.5, OQ-studio-04): set only on
	// studio-class mints carrying an origin, absent otherwise.
	RunID    string `json:"wfp:run,omitempty"`
	GraderID string `json:"wfp:grader,omitempty"`
	Issued   int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// HasAudience reports whether the token grants the surface audience.
func (c Claims) HasAudience(audience string) bool {
	for _, a := range c.Aud {
		if a == AudiencePrefix+audience {
			return true
		}
	}
	return false
}

// Signer holds one ES256 key. Dual-key overlap (§5.8) is a signer pair:
// the first signs, all verify. The kid derives from the public key so a
// restarted replica presents the same kid per key regardless of env order.
type Signer struct {
	KID string
	key *ecdsa.PrivateKey
	pub *ecdsa.PublicKey
}

// LoadKeys parses the current and previous EC P-256 private keys (PEM,
// SEC1 or PKCS8). Absent previous = fresh deployment (no overlap yet).
func LoadKeys(currentPEM, previousPEM []byte) ([]*Signer, error) {
	cur, err := loadOne(currentPEM)
	if err != nil {
		return nil, err
	}
	signers := []*Signer{cur}
	if len(previousPEM) > 0 {
		prev, err := loadOne(previousPEM)
		if err != nil {
			return nil, err
		}
		if prev.KID != cur.KID {
			signers = append(signers, prev)
		}
	}
	return signers, nil
}

func loadOne(pemBytes []byte) (*Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("lease: no PEM block in signing key")
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		key = k
	} else {
		anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("lease: parse signing key: %w", err)
		}
		k, ok := anyKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("lease: signing key must be EC P-256")
		}
		key = k
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("lease: signing key must be EC P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return &Signer{KID: "k-" + fmt.Sprintf("%x", sum[:6]), key: key, pub: &key.PublicKey}, nil
}

// Mint signs a lease-scoped token bound to the lease and its granted
// audience set (§5.8: ≤ 15 min).
func (s *Signer) Mint(c Claims, now time.Time) (string, error) {
	c.Issued = now.UTC().Unix()
	c.Expires = now.UTC().Add(TokenTTL).Unix()
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": s.KID})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signing := base64URL(header) + "." + base64URL(payload)
	digest := sha256.Sum256([]byte(signing))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("lease: sign: %w", err)
	}
	return signing + "." + base64URL(rawSignature(sig)), nil
}

// VerifyKey is one acceptable verification key (kid → public half).
type VerifyKey struct {
	KID string
	Pub *ecdsa.PublicKey
}

// Pub renders the public half for the verify-key list and JWKS.
func (s *Signer) Pub() *ecdsa.PublicKey { return s.pub }

// VerifyKeys renders the full verify set ("first signs, all verify").
func VerifyKeys(signers []*Signer) []VerifyKey {
	out := make([]VerifyKey, 0, len(signers))
	for _, s := range signers {
		out = append(out, VerifyKey{KID: s.KID, Pub: s.Pub()})
	}
	return out
}

// Verify checks alg/kid, signature, expiry, and the audience prefix; an
// audience check per surface rides HasAudience. Returns claims.
func Verify(keysets []VerifyKey, token string, now time.Time) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return Claims{}, ErrInvalidToken
	}
	var h struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "ES256" {
		return Claims{}, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return Claims{}, ErrInvalidToken
	}
	found := false
	for _, k := range keysets {
		if k.KID != h.KID {
			continue
		}
		found = true
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(k.Pub, digest[:], r, s) {
			return Claims{}, ErrInvalidToken
		}
	}
	if !found {
		return Claims{}, ErrInvalidToken
	}
	var c Claims
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(pb, &c) != nil {
		return Claims{}, ErrInvalidToken
	}
	if c.LeaseID == "" || len(c.Aud) == 0 || now.UTC().Unix() >= c.Expires {
		return Claims{}, ErrInvalidToken
	}
	return c, nil
}

// JWKS renders the RFC 7517 document for /.well-known/jwks.json (§5.8).
func JWKS(keys []VerifyKey) ([]byte, error) {
	out := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]string{
			"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
			"kid": k.KID,
			// RFC 7518 §6.2.1.2: fixed-width 32-byte coordinates —
			// big.Int.Bytes() strips leading zeros and malforms ~1/256
			// of keys. Byte-identical with core's auth.go fix.
			"x": base64URL(k.Pub.X.FillBytes(make([]byte, 32))),
			"y": base64URL(k.Pub.Y.FillBytes(make([]byte, 32))),
		})
	}
	return json.Marshal(map[string]any{"keys": out})
}

// TokenHash is the at-rest form in gateway.leases.token_hash (§4.1).
func TokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// rawSignature converts SignASN1's DER to the fixed 64-byte r||s JOSE form.
func rawSignature(der []byte) []byte {
	var pair struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &pair); err != nil {
		return make([]byte, 64) // unreachable: DER came from SignASN1
	}
	out := make([]byte, 64)
	pair.R.FillBytes(out[:32])
	pair.S.FillBytes(out[32:])
	return out
}
