package reality

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"reflect"
	"testing"
	"time"
)

func TestValidateCertAndPickDomains(t *testing.T) {
	now := time.Now()
	baseIssuer := pkix.Name{
		CommonName:   "R10",
		Organization: []string{"Let's Encrypt"},
	}

	tests := []struct {
		name   string
		cert   *x509.Certificate
		want   []string
		wantOK bool
	}{
		{
			name: "valid non-CDN cert with multiple SANs",
			cert: &x509.Certificate{
				Subject:   pkix.Name{CommonName: "blog.myhost.net"},
				Issuer:    baseIssuer,
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames: []string{
					"*.blog.myhost.net",
					"blog.myhost.net",
					"www.myhost.net",
					"blog.myhost.net",
				},
			},
			want:   []string{"blog.myhost.net", "www.myhost.net"},
			wantOK: true,
		},
		{
			name: "valid cert issued by Google Trust Services",
			cert: &x509.Certificate{
				Subject: pkix.Name{CommonName: "app.myhost.org"},
				Issuer: pkix.Name{
					CommonName:   "WE1",
					Organization: []string{"Google Trust Services"},
				},
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"app.myhost.org", "api.myhost.org"},
			},
			want:   []string{"app.myhost.org", "api.myhost.org"},
			wantOK: true,
		},
		{
			name: "valid cert issued by Amazon CA",
			cert: &x509.Certificate{
				Subject: pkix.Name{CommonName: "shop.myhost.io"},
				Issuer: pkix.Name{
					CommonName:   "Amazon RSA 2048 M02",
					Organization: []string{"Amazon"},
				},
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(24 * time.Hour),
				DNSNames:  []string{"shop.myhost.io"},
			},
			want:   []string{"shop.myhost.io"},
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
			got, ok := validateCertAndPickDomains(tc.cert, now)
			if ok != tc.wantOK || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf(
					"got (%v, %v), want (%v, %v)",
					got,
					ok,
					tc.want,
					tc.wantOK,
				)
			}
		})
	}
}

func TestIsValidDirectHTTPSResponse(t *testing.T) {
	h2TLS13 := &http.Response{
		ProtoMajor: 2,
		StatusCode: http.StatusOK,
		Header:     http.Header{"Server": []string{"nginx"}},
		TLS:        &tls.ConnectionState{Version: tls.VersionTLS13},
	}
	if !isValidDirectHTTPSResponse(h2TLS13) {
		t.Fatal("expected valid H2 + TLS 1.3 response to pass")
	}

	h1TLS13 := &http.Response{
		ProtoMajor: 1,
		StatusCode: http.StatusOK,
		Header:     http.Header{"Server": []string{"nginx"}},
		TLS:        &tls.ConnectionState{Version: tls.VersionTLS13},
	}
	if isValidDirectHTTPSResponse(h1TLS13) {
		t.Fatal("expected HTTP/1.1 response to be rejected")
	}

	h2TLS12 := &http.Response{
		ProtoMajor: 2,
		StatusCode: http.StatusOK,
		Header:     http.Header{"Server": []string{"nginx"}},
		TLS:        &tls.ConnectionState{Version: tls.VersionTLS12},
	}
	if isValidDirectHTTPSResponse(h2TLS12) {
		t.Fatal("expected TLS 1.2 response to be rejected")
	}

	h2NilTLS := &http.Response{
		ProtoMajor: 2,
		StatusCode: http.StatusOK,
		Header:     http.Header{"Server": []string{"nginx"}},
		TLS:        nil,
	}
	if isValidDirectHTTPSResponse(h2NilTLS) {
		t.Fatal("expected nil TLS state to be rejected")
	}

	h2CDN := &http.Response{
		ProtoMajor: 2,
		StatusCode: http.StatusOK,
		Header:     http.Header{"Cf-Ray": []string{"abc"}},
		TLS:        &tls.ConnectionState{Version: tls.VersionTLS13},
	}
	if isValidDirectHTTPSResponse(h2CDN) {
		t.Fatal("expected CDN response to be rejected")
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
	rejected := []struct {
		name string
		ip   string
	}{
		{"private", "192.168.1.10"},
		{"loopback", "127.0.0.1"},
		{"unspecified", "0.0.0.0"},
		{"link-local-unicast", "169.254.169.254"},
		{"link-local-multicast", "224.0.0.1"},
		{"multicast", "239.255.255.250"},
		{"ipv6", "2001:db8::1"},
		{"invalid", "not-an-ip"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ScanSubnet(context.Background(), ScanOptions{PublicIP: tc.ip}); err == nil {
				t.Fatalf("expected error for %s IP %q", tc.name, tc.ip)
			}
		})
	}
}
