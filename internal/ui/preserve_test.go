package ui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"tunx/internal/config"
)

func TestWebUIApplyPreservesCLIFieldsAndRollsBackOnDeployError(t *testing.T) {
	tmp := t.TempDir()
	setTestHome(t, tmp)
	t.Setenv("tls_cert", "")
	t.Setenv("tls_key", "")
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pre-seed CLI-configured Argo, CFIPs, CDNDomain, ALNS, and Subscription.Token
	seed := &config.Config{
		BaseDir:    baseDir,
		UUID:       "11111111-1111-4111-8111-111111111111",
		RealitySNI: "example.com",
		CDNDomain:  "cdn.example.com",
		CFIPs:      []string{"104.16.1.1"},
		ALNS:       true,
		SubEnabled: true,
		SubPort:    18080,
		SubID:      "custom-sub-token",
		ArgoProto:  "vwpt",
		ArgoDomain: "ws.example.com",
		ArgoToken:  "secret-argo-token",
		TLSCert:    "/etc/tunx/fullchain.pem",
		TLSKey:     "/etc/tunx/privkey.pem",
		Ports:      map[config.ProtoKey]int{config.ProtoVWPT: 2086},
	}
	if err := config.SaveToFile(seed); err != nil {
		t.Fatal(err)
	}

	var deployed *config.Config
	failDeploy := false
	h := NewHandlerWithToken(baseDir, Hooks{
		Deploy: func(_ context.Context, c *config.Config) error {
			if failDeploy {
				return errors.New("simulated deploy failure")
			}
			deployed = c
			return nil
		},
	}, testToken)

	// 1. Apply from Web UI (which omits argo, cf_ips, cdn_domain, alns, subscription.token)
	body := `{"protocols":{"vless_reality":443,"vless_ws":2086},"reality_sni":"example.org","subscription":{"enabled":true,"port":18080}}`
	req := newLocalRequest(http.MethodPost, "/api/apply", body)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:18081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply failed (%d): %s", rec.Code, rec.Body.String())
	}
	if deployed == nil || deployed.ArgoDomain != "ws.example.com" || deployed.ArgoToken != "secret-argo-token" {
		t.Fatalf("expected Argo fields to be preserved, got %+v", deployed)
	}
	if deployed.CDNDomain != "cdn.example.com" || !deployed.ALNS || len(deployed.CFIPs) != 1 || deployed.SubID != "custom-sub-token" {
		t.Fatalf("expected CLI-only fields to be preserved, got %+v", deployed)
	}
	if deployed.TLSCert != "/etc/tunx/fullchain.pem" || deployed.TLSKey != "/etc/tunx/privkey.pem" {
		t.Fatalf("expected custom TLS certificate paths to be preserved, got %+v", deployed)
	}

	// 2. Deploy failure must roll back tunx.json to previous state
	failDeploy = true
	body2 := `{"protocols":{"hysteria2":8443},"reality_sni":"broken.org","subscription":{"enabled":false}}`
	req = newLocalRequest(http.MethodPost, "/api/apply", body2)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:18081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on deploy error, got %d", rec.Code)
	}
	after, err := config.LoadFileConfig(baseDir)
	if err != nil {
		t.Fatalf("load config after rollback: %v", err)
	}
	if after.RealitySNI != "example.org" {
		t.Fatalf("expected tunx.json to roll back to example.org, got %q", after.RealitySNI)
	}
}
