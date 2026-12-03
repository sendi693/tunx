package reality

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"tunx/internal/core"
)

const (
	defaultConcurrency = 64
	maxConcurrency     = 128
	defaultTimeout     = 800 * time.Millisecond
)

var excludedKeywords = []string{
	"cloudflare", "akamai", "fastly", "cloudfront", "amazon",
	"apple", "microsoft", "google", "localhost", "example",
	"v2ray", "xray", "sing-box", "traefik",
}

// Candidate represents a validated Reality masquerade target in the local /24 subnet.
type Candidate struct {
	IP         string
	Domain     string
	Latency    time.Duration
	HTTPStatus int
	Issuer     string
}

// ScanOptions configures the /24 Reality SNI probe.
type ScanOptions struct {
	PublicIP    string
	Concurrency int
	Timeout     time.Duration
	Port        int // defaults to 443
	MaxResults  int // stop scanning early once this many valid candidates are found (0 = scan all)
}

// SelectBestSNI scans the local /24 subnet and returns the lowest-latency valid candidate,
// stopping early once the fastest valid neighbors are found.
func SelectBestSNI(ctx context.Context, opts ScanOptions) (Candidate, error) {
	if opts.MaxResults <= 0 {
		opts.MaxResults = 3
	}
	candidates, err := ScanSubnet(ctx, opts)
	if err != nil {
		return Candidate{}, err
	}
	if len(candidates) == 0 {
		return Candidate{}, errors.New(
			"no suitable TLS 1.3 + h2 non-CDN candidate found in local /24",
		)
	}
	return candidates[0], nil
}

// ScanSubnet probes TCP/443 (or opts.Port) across the VPS's /24 IPv4 subnet using
// rate-limited TLS 1.3 + ALPN h2 handshakes and returns valid candidates sorted by latency.
func ScanSubnet(ctx context.Context, opts ScanOptions) ([]Candidate, error) {
	pubIP := strings.TrimSpace(opts.PublicIP)
	if pubIP == "" {
		var err error
		pubIP, err = core.DetectPublicIP(ctx, "4")
		if err != nil {
			return nil, err
		}
	}
	parsed := net.ParseIP(pubIP).To4()
	if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
		return nil, fmt.Errorf("invalid or non-public IPv4 address: %q", pubIP)
	}

	conc := opts.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	if conc > maxConcurrency {
		conc = maxConcurrency
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	port := opts.Port
	if port <= 0 {
		port = 443
	}

	prefix := fmt.Sprintf("%d.%d.%d", parsed[0], parsed[1], parsed[2])
	targets := make([]string, 0, 253)
	for i := 1; i <= 254; i++ {
		ip := fmt.Sprintf("%s.%d", prefix, i)
		if ip == parsed.String() {
			continue
		}
		targets = append(targets, ip)
	}

	jobs := make(chan string, len(targets))
	for _, ip := range targets {
		jobs <- ip
	}
	close(jobs)

	scanCtx, cancelScan := context.WithCancel(ctx)
	defer cancelScan()

	var (
		mu      sync.Mutex
		results []Candidate
		wg      sync.WaitGroup
	)

	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				if c, ok := probeNeighbor(scanCtx, ip, port, timeout); ok {
					mu.Lock()
					results = append(results, c)
					done := opts.MaxResults > 0 && len(results) >= opts.MaxResults
					mu.Unlock()
					if done {
						cancelScan()
						return
					}
				}
			}
		}()
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Latency < results[j].Latency
	})
	return results, nil
}

func probeNeighbor(
	ctx context.Context,
	ip string,
	port int,
	timeout time.Duration,
) (Candidate, bool) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: timeout}

	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Candidate{}, false
	}

	tlsCfg := &tls.Config{
		ServerName:         ip,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	conn := tls.Client(rawConn, tlsCfg)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return Candidate{}, false
	}
	latency := time.Since(start)
	state := conn.ConnectionState()
	_ = conn.Close()

	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" ||
		len(state.PeerCertificates) == 0 {
		return Candidate{}, false
	}

	cert := state.PeerCertificates[0]
	domains, ok := validateCertAndPickDomains(cert, time.Now())
	if !ok {
		return Candidate{}, false
	}

	var (
		domain string
		status int
	)
	for _, d := range domains {
		if !domainResolvesToIP(ctx, d, ip, timeout) {
			continue
		}
		st, ok := checkDirectHTTPS(ctx, ip, port, d, timeout)
		if !ok {
			continue
		}
		domain = d
		status = st
		break
	}
	if domain == "" {
		return Candidate{}, false
	}

	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}

	return Candidate{
		IP:         ip,
		Domain:     domain,
		Latency:    latency,
		HTTPStatus: status,
		Issuer:     issuer,
	}, true
}

func validateCertAndPickDomains(
	cert *x509.Certificate,
	now time.Time,
) ([]string, bool) {
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, false
	}
	if cert.Issuer.String() == cert.Subject.String() {
		return nil, false
	}

	meta := strings.ToLower(
		cert.Subject.String() + " " + strings.Join(cert.DNSNames, " "),
	)
	for _, kw := range excludedKeywords {
		if strings.Contains(meta, kw) {
			return nil, false
		}
	}

	candidates := append([]string(nil), cert.DNSNames...)
	if cert.Subject.CommonName != "" {
		candidates = append(candidates, cert.Subject.CommonName)
	}
	seen := make(map[string]struct{}, len(candidates))
	var domains []string
	for _, d := range candidates {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" || strings.HasPrefix(d, "*") || !strings.Contains(d, ".") ||
			net.ParseIP(d) != nil {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		return nil, false
	}
	return domains, true
}

func domainResolvesToIP(
	ctx context.Context,
	domain, expectedIP string,
	timeout time.Duration,
) bool {
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rCtx, domain)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.IP.String() == expectedIP {
			return true
		}
	}
	return false
}

func checkDirectHTTPS(
	ctx context.Context,
	ip string,
	port int,
	domain string,
	timeout time.Duration,
) (int, bool) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	tr := &http.Transport{
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(c, network, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: domain,
			MinVersion: tls.VersionTLS13,
		},
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout * 2,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		"https://"+domain+"/",
		nil,
	)
	if err != nil {
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	_ = resp.Body.Close()

	if !isValidDirectHTTPSResponse(resp) {
		return 0, false
	}
	return resp.StatusCode, true
}

func isValidDirectHTTPSResponse(resp *http.Response) bool {
	if resp == nil || resp.ProtoMajor != 2 || resp.TLS == nil ||
		resp.TLS.Version != tls.VersionTLS13 {
		return false
	}
	if isCDNResponse(resp.Header) {
		return false
	}
	return resp.StatusCode == http.StatusOK ||
		resp.StatusCode == http.StatusMovedPermanently ||
		resp.StatusCode == http.StatusFound
}

func isCDNResponse(h http.Header) bool {
	if h.Get("CF-Ray") != "" || h.Get("X-Amz-Cf-Id") != "" {
		return true
	}
	srv := strings.ToLower(h.Get("Server"))
	for _, kw := range []string{"cloudflare", "akamai", "fastly", "cloudfront"} {
		if strings.Contains(srv, kw) {
			return true
		}
	}
	return false
}
