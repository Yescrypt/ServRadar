package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const testDay = 24 * time.Hour

// certificateFor is signed by an invented authority.
func certificateFor(t *testing.T, name string, left, life time.Duration) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ends := time.Now().Add(left)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: ends.Add(-life), NotAfter: ends}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "An authority"}}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: parsed}
}

func TestJudgeCertificate(t *testing.T) {
	for _, c := range []struct {
		name       string
		left, life time.Duration
		want       model.Severity
	}{
		{"fresh", 60 * testDay, 90 * testDay, ""},
		{"renewed in time", 16 * testDay, 90 * testDay, ""},
		{"not renewed", 10 * testDay, 90 * testDay, model.Yellow},
		{"nearly over", 2 * testDay, 90 * testDay, model.Red},
		{"over", -testDay, 90 * testDay, model.Red},
		{"lives a week", 3 * testDay, 6 * testDay, ""},
		{"lives a week, not renewed", testDay, 6 * testDay, model.Yellow},
	} {
		f, _ := judgeCertificate(certificateFor(t, "a.example", c.left, c.life).Leaf, "a.example", time.Now())
		if f.Severity != c.want {
			t.Errorf("%s: %q", c.name, f.Severity)
		}
	}
	if _, bad := judgeCertificate(certificateFor(t, "other.example", 0, testDay).Leaf, "a.example", time.Now()); bad {
		t.Error("it is for another name")
	}
}

func TestCertificates(t *testing.T) {
	s := startSite(t, true, always(200, "x"))
	s.TLS.Certificates = nil
	s.TLS.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		left := 60 * testDay
		if hello.ServerName == "old.example" {
			left = testDay
		}
		c := certificateFor(t, hello.ServerName, left, 90*testDay)
		return &c, nil
	}
	root := t.TempDir()
	// A block for this server alone must not hide the one for everybody.
	conf := "http { server { listen 127.0.0.1:443 ssl; server_name old.example; }"
	for _, name := range []string{"old.example", "new.example"} {
		conf += fmt.Sprintf(" server { listen %s ssl; server_name %s; }", s.port(), name)
	}
	conf += " server { listen 1 ssl; server_name silent.example; } server { listen 203.0.113.9:443 ssl; server_name moved.example; } server { listen 80; listen 203.0.113.9:443 ssl; server_name half.example; } server { listen 80; server_name plain.example; } }"
	if err := errors.Join(os.MkdirAll(filepath.Join(root, "etc/nginx"), 0o755), os.WriteFile(filepath.Join(root, "etc/nginx/nginx.conf"), []byte(conf), 0o644)); err != nil {
		t.Fatal(err)
	}
	result, err := testCheck(t, root).certificates(time.Now).Run(t.Context())
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Subject != "old.example" {
		t.Fatalf("%+v %v", result.Findings, err)
	}
	if len(result.Notes) != 1 || result.Notes[0].Params["count"] != "3" {
		t.Errorf("three gave no answer: %+v", result.Notes)
	}
	for name, want := range map[string]bool{"new.example": true, "gone.example": true, "silent.example": false, "moved.example": false, "half.example": false, "plain.example": true} {
		if result.Covers(model.Finding{Subject: name}) != want {
			t.Errorf("%s: is an older finding over? want %v", name, want)
		}
	}
	if len(s.requests()) != 0 {
		t.Error("a request was sent")
	}
}
