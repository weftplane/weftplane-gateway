package ssrf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBlockedRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.8.8.8", // loopback
		"10.1.2.3", "10.255.255.255", // private
		"172.16.0.1", "172.31.255.254", // 172.16/12
		"192.168.1.1",                    // private
		"169.254.169.254", "169.254.0.1", // link-local + metadata
		"0.0.0.0", "0.1.2.3", // this-network
		"::1",                     // v6 loopback
		"fc00::1", "fd12:3456::1", // unique-local
		"fe80::1",                // v6 link-local
		"::ffff:10.0.0.1",        // v4-mapped smuggling
		"::ffff:169.254.169.254", // v4-mapped metadata
	}
	for _, s := range blocked {
		if !Blocked(net.ParseIP(s)) {
			t.Errorf("%s not blocked", s)
		}
	}
	allowed := []string{
		"8.8.8.8", "93.184.216.34", "172.32.0.1", // just outside 172.16/12
		"2606:2800:220:1:248:1893:25c8:1946", // public v6
		"::ffff:8.8.8.8",                     // mapped public v4
	}
	for _, s := range allowed {
		if Blocked(net.ParseIP(s)) {
			t.Errorf("%s wrongly blocked", s)
		}
	}
}

// fakeResolver is the §8.5 injection point: it returns scripted results
// per lookup, including the rebinding case (different answers per call).
type fakeResolver struct {
	results [][]net.IP
	calls   int
}

func (f *fakeResolver) LookupIP(_ context.Context, _ string) ([]net.IP, error) {
	if f.calls >= len(f.results) {
		return nil, errors.New("fake resolver exhausted")
	}
	r := f.results[f.calls]
	f.calls++
	return r, nil
}

func TestWholesaleRefusalOnMixedResolution(t *testing.T) {
	d := NewDialer()
	d.DNS = &fakeResolver{results: [][]net.IP{{{8, 8, 8, 8}, {192, 168, 0, 1}}}}
	_, err := d.Validate(context.Background(), "mixed.example")
	if !errors.Is(err, ErrBlocked) {
		t.Errorf("mixed resolution not refused: %v", err)
	}
	if d.DNS.(*fakeResolver).calls != 1 {
		t.Errorf("resolution retried: %d calls", d.DNS.(*fakeResolver).calls)
	}
}

func TestLiteralIPValidatedWithoutDNS(t *testing.T) {
	d := NewDialer()
	d.DNS = &fakeResolver{} // zero results; must not be consulted
	if _, err := d.Validate(context.Background(), "169.254.169.254"); !errors.Is(err, ErrBlocked) {
		t.Errorf("metadata literal not blocked: %v", err)
	}
	if _, err := d.Validate(context.Background(), "[fd00::1]:8080"); !errors.Is(err, ErrBlocked) {
		t.Errorf("unique-local literal not blocked: %v", err)
	}
	if ip, err := d.Validate(context.Background(), "8.8.8.8"); err != nil || !ip.Equal(net.IPv4(8, 8, 8, 8)) {
		t.Errorf("public literal refused: %v %v", ip, err)
	}
	if d.DNS.(*fakeResolver).calls != 0 {
		t.Errorf("DNS consulted for literals: %d calls", d.DNS.(*fakeResolver).calls)
	}
}

// TestRebindingCannotWinPinsTheValidatedIP is the §8.5 DNS-rebinding
// simulation: even a hostile resolver that changes its answer between
// validation and dialing cannot redirect the dial — the dialer dials
// exactly the address it validated, and a second lookup never happens.
func TestRebindingCannotWinPinsTheValidatedIP(t *testing.T) {
	d := NewDialer()
	d.DNS = &fakeResolver{results: [][]net.IP{
		{{93, 184, 216, 34}},   // validation sees the public IP
		{{169, 254, 169, 254}}, // a "rebind" answer, never consulted
	}}
	var dialed string
	d.dialFunc = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return nil, errors.New("no real dial in test")
	}
	_, _ = d.DialContext(context.Background(), "tcp", "rebind.example:443")
	if dialed != "93.184.216.34:443" {
		t.Errorf("dial not pinned to the validated IP: %q", dialed)
	}
	if d.DNS.(*fakeResolver).calls != 1 {
		t.Errorf("validation resolved more than once: %d", d.DNS.(*fakeResolver).calls)
	}
}

func TestTLSConfigSeedsSNIAndALPN(t *testing.T) {
	cfg := tlsConfigFor(nil, "api.example.com")
	if cfg.ServerName != "api.example.com" {
		t.Errorf("SNI not seeded: %q", cfg.ServerName)
	}
	if len(cfg.NextProtos) == 0 || cfg.NextProtos[0] != "h2" {
		t.Errorf("ALPN not seeded: %v", cfg.NextProtos)
	}
	// Existing bases pass through with SNI overlaid; roots preserved.
	base := &tls.Config{RootCAs: x509.NewCertPool(), NextProtos: []string{"http/1.1"}}
	cfg = tlsConfigFor(base, "over.example")
	if cfg.ServerName != "over.example" || cfg.NextProtos[0] != "http/1.1" || cfg.RootCAs != base.RootCAs {
		t.Errorf("base config not honored: %+v", cfg)
	}
}

// TestPinnedDialEndToEnd exercises the full path: a hostname resolving to
// a public IP, the pin dialing the validated address (asserted), and TLS
// verifying the original host's certificate over that pinned connection.
func TestPinnedDialEndToEnd(t *testing.T) {
	cert := selfSignedCert(t, "allowed.example")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	d := NewDialer()
	d.DNS = &fakeResolver{results: [][]net.IP{{{93, 184, 216, 34}}}}
	listener := srv.Listener.Addr().String()
	d.dialFunc = func(ctx context.Context, network, pinned string) (net.Conn, error) {
		if pinned != "93.184.216.34:443" {
			t.Errorf("dial not pinned to validated IP: %q", pinned)
		}
		// Test seam: the pinned public IP is routed to the local listener.
		var nd net.Dialer
		return nd.DialContext(ctx, network, listener)
	}

	tr := TransportCustom(d, &tls.Config{RootCAs: pool})
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get("https://allowed.example/ping")
	if err != nil {
		t.Fatalf("pinned dial: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "pinned-ok" {
		t.Errorf("body = %q", body)
	}
}

func selfSignedCert(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
