package sub

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/naive"
	"tunx/internal/singbox"
	"tunx/internal/xray"

	"gopkg.in/yaml.v3"
)

type coreValidationFixture struct {
	baseDir     string
	certPath    string
	keyPath     string
	sbServerCfg string
	xrServerCfg string
	naiveCfg    string
	sbClientCfg string
	sbProxyCfg  string
	clashCfg    string
}

func requireCoreBin(t *testing.T, envVar string) string {
	t.Helper()
	bin := strings.TrimSpace(os.Getenv(envVar))
	if bin == "" {
		if strings.TrimSpace(os.Getenv("TUNX_REQUIRE_CORES")) == "1" {
			t.Fatalf("%s is not set while TUNX_REQUIRE_CORES=1", envVar)
		}
		t.Skipf("%s is not set; skipping real core config validation", envVar)
	}
	return bin
}

func generateSelfSignedCertP256(
	t *testing.T,
	dir, dnsName string,
) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA P-256 key: %v", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate cert serial: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: dnsName,
		},
		DNSNames:              []string{dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		tmpl,
		&priv.PublicKey,
		priv,
	)
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	certPath = filepath.Join(dir, "cert.crt")
	keyPath = filepath.Join(dir, "cert.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert.crt: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write cert.key: %v", err)
	}
	return certPath, keyPath
}

func generateX25519RealityKeypair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 keypair: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

func generateSS2022Key16(t *testing.T) string {
	t.Helper()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("generate SS2022 key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func buildCoreValidationFixture(t *testing.T) coreValidationFixture {
	t.Helper()
	tmp := t.TempDir()
	certPath, keyPath := generateSelfSignedCertP256(t, tmp, "tls.example.org")

	u, err := config.GenerateUUIDv4()
	if err != nil {
		t.Fatalf("generate UUIDv4: %v", err)
	}

	xrPriv, xrPub := generateX25519RealityKeypair(t)
	sbPriv, sbPub := generateX25519RealityKeypair(t)
	const shortID = "0123456789abcdef"

	xrKeys := &xray.Keys{
		PrivateKey: xrPriv,
		PublicKey:  xrPub,
		ShortID:    shortID,
		Decryption: "none",
		Encryption: "none",
	}
	sbKeys := &singbox.Keys{
		PrivateKey: sbPriv,
		PublicKey:  sbPub,
		ShortID:    shortID,
		SS2022Key:  generateSS2022Key16(t),
	}

	cfg := &config.Config{
		BaseDir:         tmp,
		SubDir:          filepath.Join(tmp, "sub"),
		UUID:            u,
		RealitySNI:      "www.microsoft.com",
		HY2Obfs:         "salamander-obfs-secret",
		NamePrefix:      "ci",
		SubEnabled:      true,
		SubID:           "ci-sub-token",
		SubPort:         18080,
		ArgoProto:       "vless-ws",
		ArgoDomain:      "argo.example.org",
		CFIPs:           []string{"104.16.1.1"},
		HY2BlockPrivate: true,
		WarpPolicy:      config.ParseWarpPolicy(""),
		Ports: map[config.ProtoKey]int{
			config.ProtoVLPT: 14443,
			config.ProtoXHPT: 14444,
			config.ProtoVXPT: 14445,
			config.ProtoVWPT: 14446,
			config.ProtoXUPT: 14447,
			config.ProtoXCPT: 14448,
			config.ProtoVWST: 14449,
			config.ProtoVGRT: 14450,
			config.ProtoVHPT: 14451,
			config.ProtoTRRP: 14452,
			config.ProtoVMPT: 14453,
			config.ProtoVMST: 14454,
			config.ProtoTRPT: 14455,
			config.ProtoHYPT: 14456,
			config.ProtoTUPT: 14457,
			config.ProtoANPT: 14458,
			config.ProtoARPT: 14459,
			config.ProtoSSPT: 14460,
			config.ProtoSTPT: 14461,
			config.ProtoSOPT: 14462,
			config.ProtoMXPT: 14463,
			config.ProtoHTPT: 14464,
			config.ProtoNVPT: 14465,
		},
		Usernames: map[config.ProtoKey]string{
			config.ProtoSOPT: "socksuser",
			config.ProtoMXPT: "mixeduser",
			config.ProtoHTPT: "httpsuser",
			config.ProtoNVPT: "naiveuser",
		},
		Passwords: map[config.ProtoKey]string{
			config.ProtoTRRP: "tr-reality-pass",
			config.ProtoTRPT: "tr-tls-pass",
			config.ProtoHYPT: "hy2-pass-secret",
			config.ProtoTUPT: "tuic-pass-secret",
			config.ProtoANPT: "anytls-pass-secret",
			config.ProtoARPT: "anytls-reality-pass",
			config.ProtoSTPT: "shadowtls-pass-secret",
			config.ProtoSOPT: "sockspass",
			config.ProtoMXPT: "mixedpass",
			config.ProtoHTPT: "httpspass",
			config.ProtoNVPT: "naivepass",
		},
	}

	sbServerCfg, err := singbox.WriteConfig(cfg, sbKeys, certPath, keyPath)
	if err != nil {
		t.Fatalf("singbox.WriteConfig failed: %v", err)
	}
	xrServerCfg, err := xray.WriteConfig(cfg, xrKeys, certPath, keyPath)
	if err != nil {
		t.Fatalf("xray.WriteConfig failed: %v", err)
	}
	materials := config.PublicMaterials{
		Xray:         &config.RealityPublic{PublicKey: xrKeys.PublicKey, ShortID: xrKeys.ShortID},
		VLESSEncrypt: xrKeys.Encryption,
		Singbox:      &config.RealityPublic{PublicKey: sbKeys.PublicKey, ShortID: sbKeys.ShortID},
		SS2022Key:    sbKeys.SS2022Key,
	}
	if _, err := Generate(cfg, materials, "203.0.113.10"); err != nil {
		t.Fatalf("sub.Generate failed: %v", err)
	}
	if err := naive.EnsureCoverSite(tmp); err != nil {
		t.Fatalf("naive.EnsureCoverSite failed: %v", err)
	}
	naiveText, err := naive.BuildConfig(cfg, certPath, keyPath, nil)
	if err != nil {
		t.Fatalf("naive.BuildConfig failed: %v", err)
	}
	naiveCfg := filepath.Join(tmp, naive.ConfigFileName)
	if err := config.WriteFileAtomic(naiveCfg, []byte(naiveText), 0o600); err != nil {
		t.Fatalf("write naive config: %v", err)
	}

	subTokenDir := filepath.Join(cfg.SubDir, cfg.SubID)
	return coreValidationFixture{
		baseDir:     tmp,
		certPath:    certPath,
		keyPath:     keyPath,
		sbServerCfg: sbServerCfg,
		xrServerCfg: xrServerCfg,
		naiveCfg:    naiveCfg,
		sbClientCfg: filepath.Join(subTokenDir, "singbox.json"),
		sbProxyCfg:  filepath.Join(subTokenDir, "singbox-proxy.json"),
		clashCfg:    filepath.Join(subTokenDir, "clash.yaml"),
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func TestCoreValidationFixtureGeneration(t *testing.T) {
	f := buildCoreValidationFixture(t)

	hexPin, b64Pin, err := core.CertPinSHA256(f.certPath)
	if err != nil || hexPin == "" || b64Pin == "" {
		t.Fatalf(
			"CertPinSHA256(%s) = (%q, %q, %v), want non-empty pins",
			f.certPath,
			hexPin,
			b64Pin,
			err,
		)
	}

	sbRaw, err := os.ReadFile(f.sbServerCfg)
	if err != nil {
		t.Fatalf("read sb.json: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(sbRaw, &sbDoc); err != nil {
		t.Fatalf("invalid sb.json: %v", err)
	}
	sbInbounds, ok := sbDoc["inbounds"].([]any)
	if !ok || len(sbInbounds) == 0 {
		t.Fatalf("sb.json missing inbounds")
	}
	if strings.Contains(string(sbRaw), `"type": "naive"`) {
		t.Fatalf("sb.json must not contain a naive inbound")
	}
	naiveRaw, err := os.ReadFile(f.naiveCfg)
	if err != nil {
		t.Fatalf("read naive.caddyfile: %v", err)
	}
	for _, want := range []string{
		"forward_proxy",
		`basic_auth "naiveuser" "naivepass"`,
		"probe_resistance",
		"file_server",
	} {
		if !strings.Contains(string(naiveRaw), want) {
			t.Fatalf("naive.caddyfile missing %q:\n%s", want, naiveRaw)
		}
	}

	xrRaw, err := os.ReadFile(f.xrServerCfg)
	if err != nil {
		t.Fatalf("read xr.json: %v", err)
	}
	var xrDoc map[string]any
	if err := json.Unmarshal(xrRaw, &xrDoc); err != nil {
		t.Fatalf("invalid xr.json: %v", err)
	}
	xrInbounds, ok := xrDoc["inbounds"].([]any)
	if !ok || len(xrInbounds) == 0 {
		t.Fatalf("xr.json missing inbounds")
	}

	sbClientRaw, err := os.ReadFile(f.sbClientCfg)
	if err != nil {
		t.Fatalf("read singbox.json: %v", err)
	}
	var sbClientDoc map[string]any
	if err := json.Unmarshal(sbClientRaw, &sbClientDoc); err != nil {
		t.Fatalf("invalid singbox.json: %v", err)
	}
	sbOuts, ok := sbClientDoc["outbounds"].([]any)
	if !ok || len(sbOuts) == 0 {
		t.Fatalf("singbox.json missing outbounds")
	}
	if !strings.Contains(string(sbClientRaw), "argo-vless-ws") ||
		!strings.Contains(string(sbClientRaw), "salamander") {
		t.Fatalf(
			"singbox.json missing expected Argo or Hysteria2 obfs outbound",
		)
	}
	if strings.Contains(string(sbClientRaw), "PRIVATE KEY") {
		t.Fatalf("singbox.json must not embed private key")
	}
	hasNaiveOutbound := false
	for _, item := range sbOuts {
		ob, ok := item.(map[string]any)
		if !ok || ob["type"] != "naive" || ob["tag"] != "ci-naive" {
			continue
		}
		tlsCfg, _ := ob["tls"].(map[string]any)
		if ob["udp_over_tcp"] != true || tlsCfg == nil || strings.TrimSpace(strVal(tlsCfg["certificate"])) == "" {
			t.Fatalf("singbox.json naive outbound incomplete: %#v", ob)
		}
		hasNaiveOutbound = true
		break
	}
	if !hasNaiveOutbound {
		t.Fatalf("singbox.json missing naive outbound")
	}

	clashRaw, err := os.ReadFile(f.clashCfg)
	if err != nil {
		t.Fatalf("read clash.yaml: %v", err)
	}
	var parsedClash clashConfig
	if err := yaml.Unmarshal(clashRaw, &parsedClash); err != nil {
		t.Fatalf("invalid clash.yaml: %v", err)
	}
	if len(parsedClash.Proxies) == 0 || !parsedClash.DNS.Enable ||
		len(parsedClash.Rules) == 0 {
		t.Fatalf(
			"clash.yaml incomplete: proxies=%d dns.enable=%v rules=%d",
			len(
				parsedClash.Proxies,
			),
			parsedClash.DNS.Enable,
			len(parsedClash.Rules),
		)
	}
	for _, p := range parsedClash.Proxies {
		if p.Name == "ci-naive" || p.Type == "naive" {
			t.Fatalf("clash.yaml must omit naive proxy, got %+v", p)
		}
	}
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

func TestValidateSingboxServerConfig(t *testing.T) {
	bin := requireCoreBin(t, "TUNX_SINGBOX_BIN")
	f := buildCoreValidationFixture(t)

	cmd := exec.Command(bin, "check", "-c", f.sbServerCfg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf(
			"sing-box check failed for %s: %v\n%s",
			f.sbServerCfg,
			err,
			string(out),
		)
	}
	if strings.Contains(strings.ToLower(string(out)), "deprecated") {
		t.Fatalf(
			"sing-box check reported deprecation warning for server config:\n%s",
			string(out),
		)
	}
}

func TestValidateNaiveCaddyConfig(t *testing.T) {
	bin := requireCoreBin(t, "TUNX_CADDY_BIN")
	f := buildCoreValidationFixture(t)

	cmd := exec.Command(bin, "validate", "--config", f.naiveCfg, "--adapter", "caddyfile")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("caddy validate failed for %s: %v\n%s", f.naiveCfg, err, string(out))
	}
}

func TestValidateSingboxClientConfig(t *testing.T) {
	bin := requireCoreBin(t, "TUNX_SINGBOX_BIN")
	f := buildCoreValidationFixture(t)

	for _, cfgPath := range []string{f.sbClientCfg, f.sbProxyCfg} {
		cmd := exec.Command(bin, "check", "-c", cfgPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf(
				"sing-box check failed for %s: %v\n%s",
				cfgPath,
				err,
				string(out),
			)
		}
		if strings.Contains(strings.ToLower(string(out)), "deprecated") {
			t.Fatalf(
				"sing-box check reported deprecation warning for client config %s:\n%s",
				cfgPath,
				string(out),
			)
		}
	}
}

func TestValidateXrayServerConfig(t *testing.T) {
	bin := requireCoreBin(t, "TUNX_XRAY_BIN")
	f := buildCoreValidationFixture(t)

	cmd := exec.Command(bin, "run", "-test", "-c", f.xrServerCfg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf(
			"xray run -test failed for %s: %v\n%s",
			f.xrServerCfg,
			err,
			string(out),
		)
	}
}

func TestValidateMihomoClientConfig(t *testing.T) {
	bin := requireCoreBin(t, "TUNX_MIHOMO_BIN")
	f := buildCoreValidationFixture(t)

	mihomoDir := t.TempDir()
	if mmdbSrc := strings.TrimSpace(os.Getenv("TUNX_MIHOMO_MMDB")); mmdbSrc != "" {
		mmdbDst := filepath.Join(mihomoDir, "Country.mmdb")
		if err := copyFile(mmdbSrc, mmdbDst); err != nil {
			t.Fatalf(
				"copy TUNX_MIHOMO_MMDB (%s -> %s): %v",
				mmdbSrc,
				mmdbDst,
				err,
			)
		}
	}

	cmd := exec.Command(bin, "-t", "-d", mihomoDir, "-f", f.clashCfg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf(
			"mihomo -t failed for %s: %v\n%s",
			f.clashCfg,
			err,
			string(out),
		)
	}
}
