package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunx/internal/config"
	"tunx/internal/reality"
)

func runRPC(t *testing.T, srv *Server, requests ...string) []rpcResponse {
	t.Helper()
	in := strings.NewReader(strings.Join(requests, "\n") + "\n")
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	var resps []rpcResponse
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func TestMCPInitializeAndToolsList(t *testing.T) {
	srv := NewServer(t.TempDir(), Actions{})
	resps := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
	)
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses (notification skipped), got %d", len(resps))
	}
	if resps[0].Error != nil || resps[1].Error != nil || resps[2].Error != nil {
		t.Fatalf("unexpected RPC errors: %+v", resps[:3])
	}
	if resps[3].Error == nil || resps[3].Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", resps[3].Error)
	}
	rawTools, _ := json.Marshal(resps[2].Result)
	for _, name := range []string{"tunx_status", "tunx_apply", "tunx_restart", "tunx_stop", "tunx_scan_sni", "tunx_renew"} {
		if !strings.Contains(string(rawTools), name) {
			t.Fatalf("tools/list missing %s: %s", name, string(rawTools))
		}
	}
}

func TestMCPStatusRedactsSecretsAndOptionalLinks(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}

	seed := &config.Config{
		BaseDir:    baseDir,
		UUID:       "11111111-1111-4111-8111-111111111111",
		SubID:      "secret-sub-token",
		RealitySNI: "apple.com",
		TLSCert:    "/etc/tunx/fullchain.pem",
		TLSKey:     "/etc/tunx/privkey.pem",
		HY2Obfs:    "secret-hy2-obfs",
		ArgoProto:  "vwpt",
		ArgoDomain: "ws.example.com",
		ArgoToken:  "secret-argo-token",
		Ports:      map[config.ProtoKey]int{config.ProtoVWPT: 2086, config.ProtoHYPT: 8443},
	}
	if err := config.SaveToFile(seed); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveRuntimeState(baseDir, &config.RuntimeState{
		Version:  1,
		ServerIP: "198.51.100.10",
		Links:    []config.LinkItem{{Name: "vless", URI: "vless://secret-uri#vless"}},
		Subs:     []config.SubItem{{Label: "Sub", URL: "http://198.51.100.10:18080/secret-sub-token/sub"}},
	}); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(baseDir, Actions{})
	resps := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tunx_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tunx_status","arguments":{"include_links":true}}}`,
	)
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}

	extractText := func(r rpcResponse) string {
		b, _ := json.Marshal(r.Result)
		var out struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		_ = json.Unmarshal(b, &out)
		return out.Content[0].Text
	}

	defaultText := extractText(resps[0])
	for _, secret := range []string{"secret-argo-token", "secret-sub-token", "secret-hy2-obfs", "/etc/tunx/privkey.pem", "vless://secret-uri"} {
		if strings.Contains(defaultText, secret) {
			t.Fatalf("tunx_status leaked %q by default:\n%s", secret, defaultText)
		}
	}
	if !strings.Contains(defaultText, `"token_set": true`) {
		t.Fatalf("expected token_set=true in default status:\n%s", defaultText)
	}

	withLinksText := extractText(resps[1])
	if !strings.Contains(withLinksText, "vless://secret-uri") {
		t.Fatalf("expected links when include_links=true:\n%s", withLinksText)
	}
}

func TestMCPApplyRollbackAndLifecycleTools(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	baseDir := filepath.Join(tmp, ".tunx")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var deployed *config.Config
	failDeploy := false
	restarted := false
	stopped := false
	renewed := false

	srv := NewServer(baseDir, Actions{
		Deploy: func(_ context.Context, c *config.Config) error {
			if failDeploy {
				return errors.New("deploy boom")
			}
			deployed = c
			return nil
		},
		Restart: func(_ context.Context, dir string) error {
			restarted = dir == baseDir
			return nil
		},
		Stop: func(dir string) error {
			stopped = dir == baseDir
			return nil
		},
		Renew: func(_ context.Context) error {
			renewed = true
			return nil
		},
		ScanSNI: func(_ context.Context) ([]reality.Candidate, error) {
			return []reality.Candidate{{IP: "1.1.1.1", Domain: "example.com", Latency: 12 * time.Millisecond, HTTPStatus: 200}}, nil
		},
	})

	resps := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tunx_apply","arguments":{"protocols":{"vless_reality":443},"reality_sni":"example.org"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tunx_restart","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tunx_stop","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"tunx_renew","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tunx_scan_sni","arguments":{}}}`,
	)
	if len(resps) != 5 {
		t.Fatalf("expected 5 responses, got %d", len(resps))
	}
	if deployed == nil || deployed.Ports[config.ProtoVLPT] != 443 || deployed.RealitySNI != "example.org" {
		t.Fatalf("unexpected deployed config: %+v", deployed)
	}
	if !restarted || !stopped || !renewed {
		t.Fatalf("expected restart=%v stop=%v renew=%v to all be true", restarted, stopped, renewed)
	}

	// Verify rollback on deploy error.
	failDeploy = true
	rb := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"tunx_apply","arguments":{"protocols":{"hysteria2":8443},"reality_sni":"broken.org"}}}`,
	)
	b, _ := json.Marshal(rb[0].Result)
	if !strings.Contains(string(b), `"isError":true`) {
		t.Fatalf("expected isError=true on deploy failure, got %s", string(b))
	}
	after, err := config.LoadFileConfig(baseDir)
	if err != nil || after.RealitySNI != "example.org" {
		t.Fatalf("expected tunx.json rollback to example.org, got %+v (err=%v)", after, err)
	}
}
