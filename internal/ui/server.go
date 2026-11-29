package ui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/qr"
	"tunx/internal/reality"
)

//go:embed index.html
var webAssets embed.FS

// Hooks provides lifecycle callbacks from the CLI into the Web UI server.
type Hooks struct {
	Deploy  func(*config.Config) error
	Restart func(baseDir string) error
	Stop    func(baseDir string) error
}

type stateResponse struct {
	Services map[string]bool     `json:"services"`
	Config   *config.FileConfig  `json:"config"`
	Links    []linkItem          `json:"links"`
	Subs     []subItem           `json:"subs"`
}

type linkItem struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
}

type subItem struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type scanCandidate struct {
	IP         string `json:"ip"`
	Domain     string `json:"domain"`
	LatencyMs  int64  `json:"latency_ms"`
	HTTPStatus int    `json:"http_status"`
	Issuer     string `json:"issuer"`
}

// Serve starts the embedded Web UI HTTP server on listenAddr (e.g. "127.0.0.1:18081").
func Serve(listenAddr, baseDir string, hooks Hooks) error {
	mux := NewHandler(baseDir, hooks)
	fmt.Printf("tunx Web UI listening on http://%s\n", listenAddr)
	if strings.HasPrefix(listenAddr, "127.0.0.1:") || strings.HasPrefix(listenAddr, "localhost:") {
		port := strings.SplitN(listenAddr, ":", 2)[1]
		fmt.Printf("SSH tunnel tip: ssh -L %s:%s root@<your-vps-ip>\n", port, listenAddr)
	}
	return http.ListenAndServe(listenAddr, mux)
}

// NewHandler constructs the HTTP handler for the Web UI and JSON APIs.
func NewHandler(baseDir string, hooks Hooks) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := webAssets.ReadFile("index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, buildState(baseDir))
	})

	mux.HandleFunc("/api/qr", func(w http.ResponseWriter, r *http.Request) {
		text := r.URL.Query().Get("text")
		if text == "" {
			http.Error(w, "missing text", http.StatusBadRequest)
			return
		}
		svg, err := qr.RenderSVG(text)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		_, _ = w.Write([]byte(svg))
	})

	mux.HandleFunc("/api/scan-sni", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		cands, err := reality.ScanSubnet(ctx, reality.ScanOptions{})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		out := make([]scanCandidate, 0, len(cands))
		for i, c := range cands {
			if i >= 12 {
				break
			}
			out = append(out, scanCandidate{
				IP:         c.IP,
				Domain:     c.Domain,
				LatencyMs:  c.Latency.Milliseconds(),
				HTTPStatus: c.HTTPStatus,
				Issuer:     c.Issuer,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"candidates": out})
	})

	mux.HandleFunc("/api/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var fc config.FileConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&fc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		cfg, err := config.LoadFromEnv()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		// Reset ports/flags from UI payload rather than merging stale ports.
		cfg.Ports = make(map[config.ProtoKey]int)
		cfg.SubEnabled = false
		if err := config.ApplyFileConfig(cfg, &fc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if fc.RealitySNI != "" {
			cfg.RealitySNI = fc.RealitySNI
		}
		cfg.WarpRaw = strings.TrimSpace(fc.Warp)
		cfg.WarpPolicy = config.ParseWarpPolicy(cfg.WarpRaw)
		cfg.HYJumpPort = strings.TrimSpace(fc.HY2JumpPorts)
		cfg.HY2Obfs = strings.TrimSpace(fc.HY2Obfs)
		cfg.VLESSEnc = fc.VLESSEnc
		cfg.NamePrefix = strings.TrimSpace(fc.NamePrefix)
		cfg.IPExport = strings.TrimSpace(fc.IPExport)

		if !cfg.HasXray() && !cfg.HasSingbox() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one protocol must be enabled"})
			return
		}
		if err := config.EnsureCredentials(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := config.SaveToFile(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if hooks.Deploy != nil {
			if err := hooks.Deploy(cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusOK, buildState(baseDir))
	})

	mux.HandleFunc("/api/action", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Action string `json:"action"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		switch body.Action {
		case "restart":
			if hooks.Restart != nil {
				if err := hooks.Restart(baseDir); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
			}
		case "stop":
			if hooks.Stop != nil {
				if err := hooks.Stop(baseDir); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
			}
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action"})
			return
		}
		writeJSON(w, http.StatusOK, buildState(baseDir))
	})

	return mux
}

func buildState(baseDir string) stateResponse {
	fc, err := config.LoadFileConfig(baseDir)
	if err != nil {
		fc = &config.FileConfig{Protocols: map[string]int{}}
	}
	if fc.RealitySNI == "" {
		fc.RealitySNI = "apple.com"
	}

	links, subs := parseSummary(filepath.Join(baseDir, "jh.txt"))
	return stateResponse{
		Services: map[string]bool{
			"xray":        core.IsServiceRunning("xr", filepath.Join(baseDir, "xray")),
			"singbox":     core.IsServiceRunning("sb", filepath.Join(baseDir, "sing-box")),
			"cloudflared": core.IsServiceRunning("argo", filepath.Join(baseDir, "cloudflared")),
			"sub":         core.IsServiceRunning("tunx-sub", "serve-sub"),
		},
		Config: fc,
		Links:  links,
		Subs:   subs,
	}
}

func parseSummary(jhPath string) ([]linkItem, []subItem) {
	b, err := os.ReadFile(jhPath)
	if err != nil {
		return nil, nil
	}
	var links []linkItem
	var subs []subItem
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "===") {
			continue
		}
		if strings.Contains(line, "://") && !strings.HasPrefix(line, "Base64") &&
			!strings.HasPrefix(line, "Shadowrocket") && !strings.HasPrefix(line, "Clash") && !strings.HasPrefix(line, "Sing-box") {
			name := line
			if idx := strings.LastIndex(line, "#"); idx >= 0 && idx+1 < len(line) {
				if decoded, err := url.QueryUnescape(line[idx+1:]); err == nil {
					name = decoded
				} else {
					name = line[idx+1:]
				}
			}
			links = append(links, linkItem{Name: name, URI: line})
			continue
		}
		if idx := strings.Index(line, ": http"); idx > 0 {
			subs = append(subs, subItem{
				Label: strings.TrimSpace(line[:idx]),
				URL:   strings.TrimSpace(line[idx+1:]),
			})
		}
	}
	return links, subs
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
