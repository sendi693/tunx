package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/platform"
	"tunx/internal/qr"
	"tunx/internal/reality"
)

//go:embed index.html
var webAssets embed.FS

// Hooks provides lifecycle callbacks from the CLI into the Web UI server.
type Hooks struct {
	Deploy  func(context.Context, *config.Config) error
	Restart func(baseDir string) error
	Stop    func(baseDir string) error
}

type stateResponse struct {
	Services map[string]bool    `json:"services"`
	Config   *config.FileConfig `json:"config"`
	Links    []linkItem         `json:"links"`
	Subs     []subItem          `json:"subs"`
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

const sessionCookieName = "tunx_ui_token"

func generateToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate ui auth token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// Serve starts the embedded Web UI HTTP server on listenAddr (e.g. "127.0.0.1:18081").
func Serve(listenAddr, baseDir string, hooks Hooks) error {
	return ServeContext(context.Background(), listenAddr, baseDir, hooks)
}

// ServeContext starts the embedded Web UI HTTP server and shuts down gracefully on ctx cancel.
func ServeContext(ctx context.Context, listenAddr, baseDir string, hooks Hooks) error {
	token, err := generateToken()
	if err != nil {
		return err
	}
	var allowedHosts []string
	if h, port, err := net.SplitHostPort(listenAddr); err == nil {
		h = strings.TrimSpace(h)
		if h == "0.0.0.0" || h == "::" || h == "*" || h == "" {
			allowedHosts = append(allowedHosts, "*")
		} else {
			allowedHosts = append(allowedHosts, h)
		}
		if h == "127.0.0.1" || h == "localhost" || h == "::1" {
			fmt.Printf(
				"SSH tunnel tip: ssh -L %s:%s root@<your-vps-ip>\n",
				port,
				listenAddr,
			)
		}
	}
	handler := NewHandlerWithToken(baseDir, hooks, token, allowedHosts...)
	loginURL := fmt.Sprintf("http://%s/?token=%s", listenAddr, token)
	if platform.InteractiveOutput(os.Stdout) {
		fmt.Println("tunx Web UI listening on", loginURL)
	} else {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return err
		}
		f, err := os.CreateTemp(baseDir, "ui-login-*.txt")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = fmt.Fprintln(f, loginURL)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		fmt.Println("tunx Web UI login URL saved in", f.Name())
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      180 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// NewHandler constructs the HTTP handler for the Web UI and JSON APIs with a random auth token.
func NewHandler(baseDir string, hooks Hooks) http.Handler {
	token, err := generateToken()
	if err != nil {
		panic(err)
	}
	return NewHandlerWithToken(baseDir, hooks, token)
}

// NewHandlerWithToken constructs the HTTP handler secured with token and Host/CSRF defenses.
func NewHandlerWithToken(
	baseDir string,
	hooks Hooks,
	token string,
	extraAllowedHosts ...string,
) http.Handler {
	if token == "" {
		var err error
		token, err = generateToken()
		if err != nil {
			panic(err)
		}
	}
	allowAnyHost := false
	allowedHosts := map[string]bool{
		"localhost": true,
		"127.0.0.1": true,
		"::1":       true,
	}
	for _, h := range extraAllowedHosts {
		if h == "*" {
			allowAnyHost = true
			continue
		}
		if norm, ok := normalizeHost(h); ok {
			allowedHosts[norm] = true
		}
	}

	var (
		opMu     sync.RWMutex
		scanning atomic.Bool
	)
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if qTok := r.URL.Query().Get("token"); qTok != "" {
			if !tokensEqual(qTok, token) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    token,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		data, err := webAssets.ReadFile("index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		opMu.RLock()
		st := buildState(baseDir)
		opMu.RUnlock()
		writeJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("/api/qr", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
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
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(svg))
	})

	mux.HandleFunc(
		"/api/scan-sni",
		func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !scanning.CompareAndSwap(false, true) {
				writeError(w, http.StatusTooManyRequests, "SNI scan already in progress")
				return
			}
			defer scanning.Store(false)

			ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
			defer cancel()
			cands, err := reality.ScanSubnet(ctx, reality.ScanOptions{})
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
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
		},
	)

	mux.HandleFunc("/api/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var fc config.FileConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&fc); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		opMu.Lock()
		defer opMu.Unlock()

		// Preserve CLI-configured fields that the Web UI form does not expose.
		prevBytes, prevErr := os.ReadFile(config.ConfigFilePath(baseDir))
		if existing, err := config.LoadFileConfig(baseDir); err == nil {
			if fc.Argo == nil && existing.Argo != nil {
				fc.Argo = existing.Argo
			}
			if len(fc.CFIPs) == 0 && len(existing.CFIPs) > 0 {
				fc.CFIPs = existing.CFIPs
			}
			if fc.CDNDomain == "" && existing.CDNDomain != "" {
				fc.CDNDomain = existing.CDNDomain
			}
			if !fc.ALNS && existing.ALNS {
				fc.ALNS = existing.ALNS
			}
			if fc.Subscription.Token == "" && existing.Subscription.Token != "" {
				fc.Subscription.Token = existing.Subscription.Token
			}
			if fc.TLSCert == "" && existing.TLSCert != "" {
				fc.TLSCert = existing.TLSCert
			}
			if fc.TLSKey == "" && existing.TLSKey != "" {
				fc.TLSKey = existing.TLSKey
			}
			fc.ACME, fc.DisableRenewal = existing.ACME, existing.DisableRenewal
		}

		cfg, err := config.InitializeFromEnv()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Reset ports/flags from UI payload rather than merging stale ports.
		cfg.Ports = make(map[config.ProtoKey]int)
		cfg.SubEnabled = false
		if err := config.ApplyFileConfig(cfg, &fc); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if fc.RealitySNI != "" {
			cfg.RealitySNI = strings.TrimSpace(fc.RealitySNI)
		}
		cfg.WarpRaw = strings.TrimSpace(fc.Warp)
		cfg.WarpPolicy = config.ParseWarpPolicy(cfg.WarpRaw)
		cfg.HYJumpPort = strings.TrimSpace(fc.HY2JumpPorts)
		cfg.HY2Obfs = strings.TrimSpace(fc.HY2Obfs)
		if err := cfg.ResolveHY2Obfs(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		cfg.VLESSEnc = fc.VLESSEnc
		cfg.NamePrefix = strings.TrimSpace(fc.NamePrefix)
		cfg.IPExport = strings.TrimSpace(fc.IPExport)
		if fc.SnellMode != "" {
			mode, err := config.NormalizeSnellMode(fc.SnellMode)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			cfg.SnellMode = mode
		} else {
			cfg.SnellMode = ""
		}
		if fc.SnellDNSIPPref != "" {
			pref, err := config.NormalizeSnellDNSIPPref(fc.SnellDNSIPPref)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			cfg.SnellDNSIPPref = pref
		} else {
			cfg.SnellDNSIPPref = ""
		}

		if !cfg.HasXray() && !cfg.HasSingbox() && !cfg.HasHysteria2() && !cfg.HasSnell() && !cfg.HasNaive() {
			writeError(w, http.StatusBadRequest, "at least one protocol must be enabled")
			return
		}
		if err := config.ValidateConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := config.EnsureCredentials(cfg); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := config.SaveToFile(cfg); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if hooks.Deploy != nil {
			if err := hooks.Deploy(r.Context(), cfg); err != nil {
				if prevErr == nil {
					_ = config.WriteFileAtomic(config.ConfigFilePath(baseDir), prevBytes, 0o600)
				}
				writeError(w, http.StatusInternalServerError, err.Error())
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
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		opMu.Lock()
		defer opMu.Unlock()

		switch body.Action {
		case "restart":
			if hooks.Restart != nil {
				if err := hooks.Restart(baseDir); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
		case "stop":
			if hooks.Stop != nil {
				if err := hooks.Stop(baseDir); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
			}
		default:
			writeError(w, http.StatusBadRequest, "unknown action")
			return
		}
		writeJSON(w, http.StatusOK, buildState(baseDir))
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ok := normalizeHost(r.Host)
		if !ok || (!allowAnyHost && !allowedHosts[host]) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !isAuthorized(r, token) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if r.Method == http.MethodPost {
				if !isSameOrigin(r) {
					writeError(w, http.StatusForbidden, "cross-origin request blocked")
					return
				}
				if !isJSONContentType(r.Header.Get("Content-Type")) {
					writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
					return
				}
			}
		}

		mux.ServeHTTP(w, r)
	})
}

func tokensEqual(a, b string) bool {
	if len(b) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isAuthorized(r *http.Request, token string) bool {
	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(strings.TrimSpace(auth), " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			if tokensEqual(strings.TrimSpace(parts[1]), token) {
				return true
			}
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if tokensEqual(c.Value, token) {
			return true
		}
	}
	return false
}

func normalizeHost(hostHeader string) (string, bool) {
	hostHeader = strings.TrimSpace(hostHeader)
	if hostHeader == "" {
		return "", false
	}
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		if h == "" {
			return "", false
		}
		return strings.ToLower(h), true
	}
	if strings.HasPrefix(hostHeader, "[") &&
		strings.HasSuffix(hostHeader, "]") {
		inner := hostHeader[1 : len(hostHeader)-1]
		if net.ParseIP(inner) == nil {
			return "", false
		}
		return strings.ToLower(inner), true
	}
	if strings.Contains(hostHeader, ":") {
		if net.ParseIP(hostHeader) == nil {
			return "", false
		}
		return strings.ToLower(hostHeader), true
	}
	return strings.ToLower(hostHeader), true
}

func isSameOrigin(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func buildState(baseDir string) stateResponse {
	fc, err := config.LoadFileConfig(baseDir)
	if err != nil {
		fc = &config.FileConfig{Protocols: map[string]int{}}
		// Match the secure defaults of a fresh deployment when no config
		// exists yet; legacy config files keep their stored (false) values.
		if errors.Is(err, os.ErrNotExist) {
			yes := true
			fc.BlockPrivate = &yes
			fc.HY2BlockPrivate = &yes
		}
	}
	if fc.RealitySNI == "" {
		fc.RealitySNI = "apple.com"
	}

	links, subs := parseSummary(filepath.Join(baseDir, "jh.txt"))
	return stateResponse{
		Services: core.ServiceStatuses(baseDir),
		Config:   fc,
		Links:    links,
		Subs:     subs,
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
			!strings.HasPrefix(
				line,
				"Shadowrocket",
			) &&
			!strings.HasPrefix(line, "Clash") &&
			!strings.HasPrefix(line, "Sing-box") {
			name := line
			if idx := strings.LastIndex(line, "#"); idx >= 0 &&
				idx+1 < len(line) {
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

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
