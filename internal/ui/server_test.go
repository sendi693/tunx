package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tunx/internal/config"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newLocalRequest(method, target string, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(
			method,
			"http://127.0.0.1:18081"+target,
			strings.NewReader(body),
		)
	} else {
		req = httptest.NewRequest(method, "http://127.0.0.1:18081"+target, nil)
	}
	return req
}

func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

func TestWebUIServeAndState(t *testing.T) {
	tmp := t.TempDir()
	setTestHome(t, tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jh := "=== Single Node Links ===\nvless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?security=reality#node1\n"
	if err := os.WriteFile(filepath.Join(baseDir, "jh.txt"), []byte(jh), 0o644); err != nil {
		t.Fatal(err)
	}

	var deployed *config.Config
	h := NewHandlerWithToken(baseDir, Hooks{
		Deploy: func(_ context.Context, c *config.Config) error {
			deployed = c
			return nil
		},
	}, testToken)

	req := newLocalRequest(http.MethodGet, "/", "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "tunx Web Console") {
		t.Fatalf("unexpected index response: %d", rec.Code)
	}

	if strings.Contains(rec.Body.String(), "onclick=\"pickSNI") ||
		strings.Contains(rec.Body.String(), "onclick='copyText") ||
		strings.Contains(rec.Body.String(), "onclick='openQR") {
		t.Fatalf(
			"index.html still contains unsafe inline onclick interpolation",
		)
	}

	req = newLocalRequest(http.MethodGet, "/?token="+testToken, "")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf(
			"expected 303 redirect to /, got %d loc=%q",
			rec.Code,
			rec.Header().Get("Location"),
		)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName ||
		cookies[0].Value != testToken {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}
	if !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf(
			"expected HttpOnly SameSite=Strict cookie, got %+v",
			cookies[0],
		)
	}
	sessionCookie := cookies[0]

	req = newLocalRequest(http.MethodGet, "/api/state", "")
	req.AddCookie(sessionCookie)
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

	req = newLocalRequest(
		http.MethodGet,
		"/api/qr?text=https://example.org",
		"",
	)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "<svg ") {
		t.Fatalf("unexpected /api/qr response: %d", rec.Code)
	}

	body := `{"protocols":{"vless_reality":443},"reality_sni":"example.org","subscription":{"enabled":true,"port":18080}}`
	req = newLocalRequest(http.MethodPost, "/api/apply", body)
	req.AddCookie(sessionCookie)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:18081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf(
			"unexpected /api/apply code %d: %s",
			rec.Code,
			rec.Body.String(),
		)
	}
	if deployed == nil || deployed.Ports[config.ProtoVLPT] != 443 ||
		deployed.RealitySNI != "example.org" {
		t.Fatalf("unexpected deployed config: %+v", deployed)
	}
}

func TestWebUIAuthAndCSRFDefenses(t *testing.T) {
	tmp := t.TempDir()
	setTestHome(t, tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}

	h := NewHandlerWithToken(baseDir, Hooks{}, testToken, "192.168.1.50")

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/state"},
		{http.MethodGet, "/api/qr?text=abc"},
		{http.MethodPost, "/api/apply"},
		{http.MethodPost, "/api/action"},
		{http.MethodPost, "/api/scan-sni"},
	} {
		req := newLocalRequest(tc.method, tc.path, "{}")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf(
				"%s %s without token: got %d, want 401",
				tc.method,
				tc.path,
				rec.Code,
			)
		}
	}

	req := newLocalRequest(http.MethodGet, "/?token=wrong", "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong query token: got %d, want 401", rec.Code)
	}

	req = newLocalRequest(http.MethodGet, "/api/state", "")
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer token: got %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(
		http.MethodGet,
		"http://evil.example:18081/api/state",
		nil,
	)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed Host: got %d, want 403", rec.Code)
	}

	for _, host := range []string{"localhost:18081", "[::1]:18081", "192.168.1.50:18081"} {
		req = httptest.NewRequest(
			http.MethodGet,
			"http://"+host+"/api/state",
			nil,
		)
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowed Host %s: got %d, want 200", host, rec.Code)
		}
	}

	req = newLocalRequest(http.MethodPost, "/api/action", `{"action":"stop"}`)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://attacker.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin Origin header: got %d, want 403", rec.Code)
	}

	req = newLocalRequest(http.MethodPost, "/api/action", `{"action":"stop"}`)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site header: got %d, want 403", rec.Code)
	}

	req = newLocalRequest(http.MethodPost, "/api/action", `{"action":"stop"}`)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON Content-Type: got %d, want 415", rec.Code)
	}
}

func TestWebUIMutatingEndpointsSerialized(t *testing.T) {
	tmp := t.TempDir()
	setTestHome(t, tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var active int32
	var overlap int32
	h := NewHandlerWithToken(baseDir, Hooks{
		Restart: func(string) error {
			if atomic.AddInt32(&active, 1) > 1 {
				atomic.StoreInt32(&overlap, 1)
			}
			time.Sleep(40 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			return nil
		},
		Stop: func(string) error {
			if atomic.AddInt32(&active, 1) > 1 {
				atomic.StoreInt32(&overlap, 1)
			}
			time.Sleep(40 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			return nil
		},
	}, testToken)

	var wg sync.WaitGroup
	for _, action := range []string{"restart", "stop", "restart"} {
		wg.Add(1)
		go func(act string) {
			defer wg.Done()
			req := newLocalRequest(
				http.MethodPost,
				"/api/action",
				`{"action":"`+act+`"}`,
			)
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf(
					"action %s failed: %d %s",
					act,
					rec.Code,
					rec.Body.String(),
				)
			}
		}(action)
	}
	wg.Wait()
	if atomic.LoadInt32(&overlap) != 0 {
		t.Fatalf("concurrent /api/action calls overlapped despite mutex")
	}
}

func TestWebUIApplyFirstTimeRollbackAndBaseDirIsolation(t *testing.T) {
	homeDir := t.TempDir()
	setTestHome(t, homeDir)
	t.Setenv("tls_cert", "")
	t.Setenv("tls_key", "")
	t.Setenv("reym", "")

	customBaseDir := filepath.Join(t.TempDir(), "custom-tunx")
	var deployed *config.Config
	failDeploy := true
	h := NewHandlerWithToken(customBaseDir, Hooks{
		Deploy: func(_ context.Context, c *config.Config) error {
			deployed = c
			if failDeploy {
				return errors.New("simulated first-time deploy failure")
			}
			return nil
		},
	}, testToken)

	body := `{"protocols":{"vless_reality":443},"reality_sni":"example.org","subscription":{"enabled":false}}`

	req := newLocalRequest(http.MethodPost, "/api/apply", body)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:18081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on deploy error, got %d: %s", rec.Code, rec.Body.String())
	}
	if deployed == nil || deployed.BaseDir != customBaseDir || deployed.SubDir != filepath.Join(customBaseDir, "sub") {
		t.Fatalf("expected deployed config to use customBaseDir %q, got %+v", customBaseDir, deployed)
	}
	if _, err := os.Stat(config.ConfigFilePath(customBaseDir)); !os.IsNotExist(err) {
		t.Fatalf("expected newly created tunx.json to be removed on first-time deploy failure, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".tunx")); !os.IsNotExist(err) {
		t.Fatalf("expected $HOME/.tunx not to be created when custom baseDir is used, stat err=%v", err)
	}

	failDeploy = false
	req = newLocalRequest(http.MethodPost, "/api/apply", body)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:18081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on apply, got %d: %s", rec.Code, rec.Body.String())
	}
	fc, err := config.LoadFileConfig(customBaseDir)
	if err != nil {
		t.Fatalf("expected tunx.json in customBaseDir: %v", err)
	}
	if fc.Protocols["vless_reality"] != 443 || fc.RealitySNI != "example.org" {
		t.Fatalf("unexpected saved config in customBaseDir: %+v", fc)
	}
	if _, err := os.Stat(filepath.Join(homeDir, ".tunx")); !os.IsNotExist(err) {
		t.Fatalf("expected $HOME/.tunx still not to exist, stat err=%v", err)
	}
}
