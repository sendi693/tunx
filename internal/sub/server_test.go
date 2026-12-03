package sub

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServeDisablesDirectoryListing(t *testing.T) {
	root := t.TempDir()
	tokenDir := filepath.Join(root, "secret-token")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokenDir, "sub"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(root)

	for _, p := range []string{"/", "/secret-token", "/secret-token/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf(
				"GET %s: got status %d, want 404 (body=%q)",
				p,
				rec.Code,
				rec.Body.String(),
			)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/secret-token/sub", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "payload" {
		t.Fatalf(
			"GET /secret-token/sub: got status %d body=%q, want 200 payload",
			rec.Code,
			rec.Body.String(),
		)
	}
}
