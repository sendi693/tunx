package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestWebUIServeAndState(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jh := "=== Single Node Links ===\nvless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?security=reality#node1\n"
	if err := os.WriteFile(filepath.Join(baseDir, "jh.txt"), []byte(jh), 0o644); err != nil {
		t.Fatal(err)
	}

	var deployed *config.Config
	h := NewHandler(baseDir, Hooks{
		Deploy: func(c *config.Config) error {
			deployed = c
			return nil
		},
	})

	// 1. Index HTML
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "tunx Web Console") {
		t.Fatalf("unexpected index response: %d", rec.Code)
	}

	// 2. State JSON
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected /api/state code: %d", rec.Code)
	}
	var st stateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(st.Links) != 1 || st.Links[0].Name != "node1" {
		t.Fatalf("unexpected links: %+v", st.Links)
	}

	// 3. QR SVG
	req = httptest.NewRequest(http.MethodGet, "/api/qr?text=https://example.org", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<svg ") {
		t.Fatalf("unexpected /api/qr response: %d", rec.Code)
	}

	// 4. Apply config
	body := `{"protocols":{"vless_reality":443},"reality_sni":"example.org","subscription":{"enabled":true,"port":18080}}`
	req = httptest.NewRequest(http.MethodPost, "/api/apply", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected /api/apply code %d: %s", rec.Code, rec.Body.String())
	}
	if deployed == nil || deployed.Ports[config.ProtoVLPT] != 443 || deployed.RealitySNI != "example.org" {
		t.Fatalf("unexpected deployed config: %+v", deployed)
	}
}
