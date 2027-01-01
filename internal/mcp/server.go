package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/engine"
	"tunx/internal/reality"
)

const protocolVersion = "2024-11-05"

// Actions allows tests to inject mock engine operations while defaulting to internal/engine.
type Actions struct {
	Deploy  func(context.Context, *config.Config) error
	Restart func(context.Context, string) error
	Stop    func(string) error
	Renew   func(context.Context) error
	ScanSNI func(context.Context) ([]reality.Candidate, error)
}

func defaultActions() Actions {
	return Actions{
		Deploy:  engine.Deploy,
		Restart: engine.Restart,
		Stop:    engine.Down,
		Renew:   func(ctx context.Context) error { return engine.RunRenewal(ctx, false) },
		ScanSNI: func(ctx context.Context) ([]reality.Candidate, error) {
			return reality.ScanSubnet(ctx, reality.ScanOptions{})
		},
	}
}

type Server struct {
	baseDir string
	actions Actions
	opMu    sync.Mutex
}

func NewServer(baseDir string, actions Actions) *Server {
	def := defaultActions()
	if actions.Deploy == nil {
		actions.Deploy = def.Deploy
	}
	if actions.Restart == nil {
		actions.Restart = def.Restart
	}
	if actions.Stop == nil {
		actions.Stop = def.Stop
	}
	if actions.Renew == nil {
		actions.Renew = def.Renew
	}
	if actions.ScanSNI == nil {
		actions.ScanSNI = def.ScanSNI
	}
	return &Server{baseDir: baseDir, actions: actions}
}

// ServeStdio runs the MCP JSON-RPC 2.0 server over stdin/stdout.
// os.Stdout is redirected to os.Stderr for the duration of the loop so engine logs never corrupt JSON-RPC framing.
func ServeStdio(ctx context.Context, baseDir string) error {
	rpcOut := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = rpcOut }()
	return NewServer(baseDir, Actions{}).Serve(ctx, os.Stdin, rpcOut)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		// Notifications have no ID and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "tunx",
					"version": "1.0.0",
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		res, isErr := s.callTool(ctx, params.Name, params.Arguments)
		data, _ := json.MarshalIndent(res, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(data)},
				},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, bool) {
	switch name {
	case "tunx_status":
		var args struct {
			IncludeLinks bool `json:"include_links"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return map[string]string{"error": err.Error()}, true
			}
		}
		return s.statusSnapshot(args.IncludeLinks), false

	case "tunx_apply":
		var fc config.FileConfig
		if err := json.Unmarshal(rawArgs, &fc); err != nil {
			return map[string]string{"error": "invalid config JSON: " + err.Error()}, true
		}
		s.opMu.Lock()
		defer s.opMu.Unlock()

		prevBytes, prevErr := os.ReadFile(config.ConfigFilePath(s.baseDir))
		cfg, err := config.ResolveFileConfig(s.baseDir, &fc, os.LookupEnv)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if err := config.SaveToFile(cfg); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if err := s.actions.Deploy(ctx, cfg); err != nil {
			if prevErr == nil {
				_ = config.WriteFileAtomic(config.ConfigFilePath(cfg.BaseDir), prevBytes, 0o600)
			} else if errors.Is(prevErr, os.ErrNotExist) {
				_ = os.Remove(config.ConfigFilePath(cfg.BaseDir))
			}
			return map[string]string{"error": err.Error()}, true
		}
		return s.statusSnapshot(false), false

	case "tunx_restart":
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if err := s.actions.Restart(ctx, s.baseDir); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return s.statusSnapshot(false), false

	case "tunx_stop":
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if err := s.actions.Stop(s.baseDir); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return s.statusSnapshot(false), false

	case "tunx_scan_sni":
		scanCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		cands, err := s.actions.ScanSNI(scanCtx)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		type candOut struct {
			IP         string `json:"ip"`
			Domain     string `json:"domain"`
			LatencyMs  int64  `json:"latency_ms"`
			HTTPStatus int    `json:"http_status"`
			Issuer     string `json:"issuer"`
		}
		out := make([]candOut, 0, min(len(cands), 12))
		for i, c := range cands {
			if i >= 12 {
				break
			}
			out = append(out, candOut{
				IP:         c.IP,
				Domain:     c.Domain,
				LatencyMs:  c.Latency.Milliseconds(),
				HTTPStatus: c.HTTPStatus,
				Issuer:     c.Issuer,
			})
		}
		return map[string]any{"candidates": out}, false

	case "tunx_renew":
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if err := s.actions.Renew(ctx); err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return map[string]string{"status": "ok"}, false

	default:
		return map[string]string{"error": fmt.Sprintf("unknown tool %q", name)}, true
	}
}

func (s *Server) statusSnapshot(includeLinks bool) map[string]any {
	fc, err := config.LoadFileConfig(s.baseDir)
	if err != nil {
		fc = &config.FileConfig{Protocols: map[string]int{}}
	}
	// Redact sensitive credentials and paths before returning to external agents.
	fc.Subscription.Token = ""
	fc.TLSCert = ""
	fc.TLSKey = ""
	if fc.HY2Obfs != "" {
		fc.HY2Obfs = "[REDACTED]"
	}
	if fc.Argo != nil {
		argoCopy := *fc.Argo
		argoCopy.TokenSet = strings.TrimSpace(argoCopy.Token) != ""
		argoCopy.Token = ""
		fc.Argo = &argoCopy
	}

	out := map[string]any{
		"services": core.ServiceStatuses(s.baseDir),
		"config":   fc,
	}
	if st, err := config.LoadRuntimeState(s.baseDir); err == nil {
		out["server_ip"] = st.ServerIP
		out["argo_domain"] = st.ArgoDomain
		out["link_count"] = len(st.Links)
		out["sub_count"] = len(st.Subs)
		if includeLinks {
			out["links"] = st.Links
			out["subs"] = st.Subs
		}
	}
	return out
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "tunx_status",
			"description": "Get tunx service running statuses and sanitized configuration. Set include_links=true only when node URIs/subscription URLs are explicitly requested.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"include_links": map[string]any{
						"type":        "boolean",
						"description": "Include generated node URIs and subscription URLs (contains credentials; default false).",
					},
				},
			},
		},
		{
			"name":        "tunx_apply",
			"description": "Apply a FileConfig payload to ~/.tunx/tunx.json and deploy services atomically (rolls back on failure). Omitted secret fields (argo.token, subscription.token, tls_cert, tls_key) are preserved.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"protocols": map[string]any{
						"type":                 "object",
						"description":          "Map of protocol name (e.g. vless_reality, hysteria2, tuic, anytls, naive, snell, vless_ws) to port.",
						"additionalProperties": map[string]any{"type": "integer"},
					},
					"reality_sni":     map[string]any{"type": "string"},
					"tls_server_name": map[string]any{"type": "string"},
					"warp":            map[string]any{"type": "string"},
					"subscription": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"enabled": map[string]any{"type": "boolean"},
							"port":    map[string]any{"type": "integer"},
						},
					},
					"argo": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"protocol": map[string]any{"type": "string"},
							"domain":   map[string]any{"type": "string"},
							"token":    map[string]any{"type": "string"},
							"udp":      map[string]any{"type": "boolean"},
						},
					},
					"cf_ips": map[string]any{
						"type":  "array",
						"items": map[string]any{"type": "string"},
					},
					"name_prefix": map[string]any{"type": "string"},
				},
				"required": []string{"protocols"},
			},
		},
		{
			"name":        "tunx_restart",
			"description": "Restart all configured tunx services.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tunx_stop",
			"description": "Stop all running tunx services and clear Hysteria2 port-hopping rules.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tunx_scan_sni",
			"description": "Scan the local /24 subnet for TLS 1.3 + h2 Reality SNI candidates.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tunx_renew",
			"description": "Run a one-shot TLS certificate check/renewal.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}
