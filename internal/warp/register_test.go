package warp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterWithEndpoint(t *testing.T) {
	clientID := base64.StdEncoding.EncodeToString([]byte{215, 69, 233})
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Fatalf("unexpected method: %s", r.Method)
			}
			var req regRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode req: %v", err)
			}
			if req.Key == "" {
				t.Fatal("expected non-empty public key")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
			"config": {
				"client_id": "` + clientID + `",
				"interface": {
					"addresses": {
						"v4": "172.16.0.2",
						"v6": "2606:4700:110:8a36:1234:5678:9abc:def0/128"
					}
				}
			}
		}`))
		}),
	)
	defer srv.Close()

	creds, err := registerWithEndpoint(
		context.Background(),
		srv.Client(),
		srv.URL,
	)
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if creds.PrivateKey == "" {
		t.Fatal("expected non-empty private key")
	}
	if creds.IPv6 != "2606:4700:110:8a36:1234:5678:9abc:def0" {
		t.Fatalf("unexpected IPv6: %q", creds.IPv6)
	}
	if len(creds.Reserved) != 3 || creds.Reserved[0] != 215 ||
		creds.Reserved[1] != 69 ||
		creds.Reserved[2] != 233 {
		t.Fatalf("unexpected reserved: %v", creds.Reserved)
	}
}
