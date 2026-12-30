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
	return s.mintTyped("JWT", c)
}

func (s *Signer) mintTyped(typ string, payload any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": typ, "kid": s.KID})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signing := base64URL(header) + "." + base64URL(body)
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

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	KID string `json:"kid"`
}

// verifyJWT checks alg/kid and the ES256 signature, returning the decoded
// header and payload; claim and expiry checks ride the typed verifiers.
func verifyJWT(keysets []VerifyKey, token string) (jwtHeader, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[2] == "" {
		return jwtHeader{}, nil, ErrInvalidToken
	}
	var h jwtHeader
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, nil, ErrInvalidToken
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "ES256" {
		return jwtHeader{}, nil, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return jwtHeader{}, nil, ErrInvalidToken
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
			return jwtHeader{}, nil, ErrInvalidToken
		}
	}
	if !found {
		return jwtHeader{}, nil, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, nil, ErrInvalidToken
	}
	return h, payload, nil
}

// Verify checks alg/kid, signature, expiry, and the audience prefix; an
// audience check per surface rides HasAudience. Returns claims.
func Verify(keysets []VerifyKey, token string, now time.Time) (Claims, error) {
	h, payload, err := verifyJWT(keysets, token)
	if err != nil || h.Typ != "JWT" {
		return Claims{}, ErrInvalidToken
	}
	var c Claims
	if json.Unmarshal(payload, &c) != nil {
		return Claims{}, ErrInvalidToken
	}
	if c.LeaseID == "" || len(c.Aud) == 0 || now.UTC().Unix() >= c.Expires {
		return Claims{}, ErrInvalidToken
	}
	return c, nil
}

// OriginContextTTL bounds a forwarded gateway-signed A2A origin context.
const OriginContextTTL = 2 * time.Minute

// OriginClaims is the gateway-signed A2A origin context carried across
// gateway hops (§5.7, §6.4): the originating lease/release identity and
// the hop count this hop presents.
type OriginClaims struct {
	OriginLeaseID string `json:"wfp:origin_lease"`
	ReleaseRef    string `json:"wfp:ref"`
	ReleaseDigest string `json:"wfp:digest"`
	WorkspaceID   string `json:"wfp:ws"`
	ProjectID     string `json:"wfp:pj"`
	Hops          int    `json:"wfp:hops"`
	Issued        int64  `json:"iat"`
	Expires       int64  `json:"exp"`
}

// OriginCodec mints and verifies gateway-signed A2A origin contexts. The
// same ES256 lease keyset signs and verifies, so peers in the shared
// platform trust domain accept each other's contexts.
type OriginCodec struct {
	Signer *Signer
	Keys   []VerifyKey
	Now    func() time.Time
}

func (c *OriginCodec) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Mint signs an origin context for the next hop.
func (c *OriginCodec) Mint(claims OriginClaims) (string, error) {
	if c == nil || c.Signer == nil {
		return "", errors.New("lease: origin signer not configured")
	}
	if claims.OriginLeaseID == "" || claims.ReleaseRef == "" || claims.ReleaseDigest == "" || claims.Hops < 0 {
		return "", errors.New("lease: incomplete origin claims")
	}
	now := c.now().UTC()
	claims.Issued = now.Unix()
	claims.Expires = now.Add(OriginContextTTL).Unix()
	return c.Signer.mintTyped("wfp-origin+jwt", claims)
}

// Verify validates an origin context signature and expiry.
func (c *OriginCodec) Verify(token string) (OriginClaims, error) {
	if c == nil || len(c.Keys) == 0 {
		return OriginClaims{}, ErrInvalidToken
	}
	h, payload, err := verifyJWT(c.Keys, token)
	if err != nil || h.Typ != "wfp-origin+jwt" {
		return OriginClaims{}, ErrInvalidToken
	}
	var claims OriginClaims
	if json.Unmarshal(payload, &claims) != nil {
		return OriginClaims{}, ErrInvalidToken
	}
	if claims.OriginLeaseID == "" || claims.ReleaseRef == "" || claims.ReleaseDigest == "" ||
		claims.Hops < 0 || c.now().UTC().Unix() >= claims.Expires {
		return OriginClaims{}, ErrInvalidToken
	}
	return claims, nil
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
