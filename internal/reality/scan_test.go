package reality

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"testing"
	"time"
)

func TestValidateCertAndPickDomain(t *testing.T) {
	now := time.Now()
	baseIssuer := pkix.Name{CommonName: "R10", Organization: []string{"Let's Encrypt"}}

	tests := []struct {
		name   string
		cert   *x509.Certificate
		want   string
		wantOK bool
	}{
		{
			name: "valid non-CDN cert",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "blog.myhost.net"},
				Issuer:    baseIssuer,
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"*.blog.myhost.net", "blog.myhost.net"},
			},
			want:   "blog.myhost.net",
			wantOK: true,
		},
		{
			name: "expired cert",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "blog.example-host.net"},
				Issuer:    baseIssuer,
				NotBefore: now.Add(-48 * time.Hour),
				NotAfter:  now.Add(-time.Hour),
				DNSNames:  []string{"blog.example-host.net"},
			},
			wantOK: false,
		},
		{
			name: "self-signed cert",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "blog.example-host.net"},
				Issuer:    pkix.Name{CommonName: "blog.example-host.net"},
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"blog.example-host.net"},
			},
			wantOK: false,
		},
		{
			name: "excluded cloudflare cert",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "sni.cloudflaressl.com"},
				Issuer:    pkix.Name{CommonName: "Cloudflare Inc ECC CA-3"},
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"sni.cloudflaressl.com"},
			},
			wantOK: false,
		},
		{
			name: "wildcard only",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "*.host.net"},
				Issuer:    baseIssuer,
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"*.host.net"},
			},
			wantOK: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := validateCertAndPickDomain(tc.cert, now)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestIsCDNResponse(t *testing.T) {
	if !isCDNResponse(http.Header{"Cf-Ray": []string{"123"}}) {
		t.Fatal("expected CF-Ray to be detected as CDN")
	}
	if !isCDNResponse(http.Header{"Server": []string{"cloudflare"}}) {
		t.Fatal("expected cloudflare Server header to be detected as CDN")
	}
	if isCDNResponse(http.Header{"Server": []string{"nginx"}}) {
		t.Fatal("did not expect nginx to be detected as CDN")
	}
}

func TestScanSubnetRejectsPrivateIP(t *testing.T) {
	if _, err := ScanSubnet(context.Background(), ScanOptions{PublicIP: "192.168.1.10"}); err == nil {
		t.Fatal("expected error for private IP")
	}
	if _, err := ScanSubnet(context.Background(), ScanOptions{PublicIP: "127.0.0.1"}); err == nil {
		t.Fatal("expected error for loopback IP")
	}
}
