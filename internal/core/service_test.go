package core

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestCertPinSHA256(t *testing.T) {
	dir := t.TempDir()
	certPath, _, err := EnsureSelfSignedCert(dir, "example.com")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}

	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("expected valid PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	wantCertSum := sha256.Sum256(block.Bytes)
	wantHex := hex.EncodeToString(wantCertSum[:])
	wantCertB64 := base64.StdEncoding.EncodeToString(wantCertSum[:])

	wantSPKISum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	wantSPKIB64 := base64.StdEncoding.EncodeToString(wantSPKISum[:])

	gotHex, gotB64, err := CertPinSHA256(certPath)
	if err != nil {
		t.Fatalf("CertPinSHA256: %v", err)
	}
	if gotHex != wantHex {
		t.Errorf("hexPin = %q, want %q", gotHex, wantHex)
	}
	if gotB64 != wantSPKIB64 {
		t.Errorf("b64Pin = %q, want SPKI sha256 %q", gotB64, wantSPKIB64)
	}
	if gotB64 == wantCertB64 {
		t.Errorf("b64Pin unexpectedly equals full cert DER sha256 instead of SPKI sha256")
	}
}

func TestCertPinSHA256InvalidInputs(t *testing.T) {
	dir := t.TempDir()

	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CertPinSHA256(badPEM); err == nil {
		t.Error("expected error for invalid PEM")
	}

	badDER := filepath.Join(dir, "bad_der.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")})
	if err := os.WriteFile(badDER, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CertPinSHA256(badDER); err == nil {
		t.Error("expected error for invalid x509 DER")
	}
}

func TestEnsureSelfSignedCertRegeneratesOnCNChange(t *testing.T) {
	dir := t.TempDir()

	certPath, _, err := EnsureSelfSignedCert(dir, "apple.com")
	if err != nil {
		t.Fatalf("initial EnsureSelfSignedCert: %v", err)
	}
	firstPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read first cert: %v", err)
	}

	// Same CN should reuse the existing certificate without rewriting it.
	if _, _, err := EnsureSelfSignedCert(dir, "apple.com"); err != nil {
		t.Fatalf("reuse EnsureSelfSignedCert: %v", err)
	}
	secondPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read reused cert: %v", err)
	}
	if string(secondPEM) != string(firstPEM) {
		t.Fatal("expected existing certificate to be reused when CN is unchanged")
	}

	// Empty CN should also preserve the existing valid certificate.
	if _, _, err := EnsureSelfSignedCert(dir); err != nil {
		t.Fatalf("empty CN EnsureSelfSignedCert: %v", err)
	}
	thirdPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read preserved cert: %v", err)
	}
	if string(thirdPEM) != string(firstPEM) {
		t.Fatal("expected existing certificate to be preserved when CN is omitted")
	}

	// Changing CN should regenerate cert.crt with the new domain.
	if _, _, err := EnsureSelfSignedCert(dir, "updated.example.org"); err != nil {
		t.Fatalf("updated CN EnsureSelfSignedCert: %v", err)
	}
	updatedPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read updated cert: %v", err)
	}
	if string(updatedPEM) == string(firstPEM) {
		t.Fatal("expected certificate to regenerate when CN changed")
	}
	block, _ := pem.Decode(updatedPEM)
	if block == nil {
		t.Fatal("expected valid PEM block after regeneration")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse updated cert: %v", err)
	}
	if cert.Subject.CommonName != "updated.example.org" {
		t.Fatalf("CommonName = %q, want updated.example.org", cert.Subject.CommonName)
	}
}

func TestStopAllProcessMatchingExcludesSelfAndTunx(t *testing.T) {
	procRoot := t.TempDir()
	baseDir := "/home/user/.tunx"

	writeProc := func(pid, cmdline string) {
		t.Helper()
		pdir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeProc("101", baseDir+"/xray\x00run\x00-c\x00"+baseDir+"/xr.json\x00")
	writeProc("102", baseDir+"/sing-box\x00run\x00-c\x00"+baseDir+"/sb.json\x00")
	writeProc("103", baseDir+"/cloudflared\x00tunnel\x00run\x00")
	writeProc("104", baseDir+"/tunx\x00serve-sub\x00")
	writeProc("105", baseDir+"/tunx\x00ui\x00--listen\x00127.0.0.1:18081\x00")
	writeProc("106", baseDir+"/tunx\x00down\x00")
	writeProc("107", baseDir+"/xray\x00run\x00-c\x00"+baseDir+"/xr.json\x00") // selfPID

	var matched []int
	for _, pat := range stopProcessPatterns(baseDir) {
		pids, err := findMatchingPIDs(procRoot, pat, 107)
		if err != nil {
			t.Fatalf("findMatchingPIDs(%q): %v", pat, err)
		}
		matched = append(matched, pids...)
	}
	sort.Ints(matched)

	want := []int{101, 102, 103, 104}
	if !reflect.DeepEqual(matched, want) {
		t.Fatalf("matched PIDs = %v, want %v", matched, want)
	}

	wantServices := []string{"xr", "sb", "argo", "tunx-sub"}
	if !reflect.DeepEqual(managedServices, wantServices) {
		t.Fatalf("managedServices = %v, want %v", managedServices, wantServices)
	}
}
