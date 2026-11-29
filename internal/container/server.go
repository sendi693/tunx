package container

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tunx/internal/config"
)

// Serve runs the single-port container HTTP + VLESS-WS server (replacing container/nodejs).
func Serve(extraStart func()) error {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "3000"
	}

	uuid := strings.TrimSpace(os.Getenv("uuid"))
	if uuid == "" {
		var err error
		uuid, err = config.GenerateUUIDv4()
		if err != nil {
			return err
		}
	}
	uuidBytes, err := parseUUIDBytes(uuid)
	if err != nil {
		return fmt.Errorf("invalid uuid: %w", err)
	}

	domain := strings.TrimSpace(os.Getenv("DOMAIN"))
	if domain == "" {
		domain = "YOUR.DOMAIN"
	}

	name := strings.TrimSpace(os.Getenv("NAME"))
	if name == "" {
		name, _ = os.Hostname()
	}

	vlessLink := fmt.Sprintf("vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2F#Vl-ws-tls-%s",
		uuid, domain, domain, domain, name)

	if extraStart != nil {
		go extraStart()
	}

	home, _ := os.UserHomeDir()
	jhPath := filepath.Join(home, ".tunx", "jh.txt")

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			ws, err := upgradeWebSocket(w, r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			go handleVLESS(ws, uuidBytes)
			return
		}

		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintln(w, "tunx container is running.")
			return
		}

		if r.URL.Path == "/"+uuid {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if data, err := os.ReadFile(jhPath); err == nil && len(data) > 0 {
				_, _ = fmt.Fprintf(w, "%s\n%s", vlessLink, string(data))
				return
			}
			_, _ = fmt.Fprintln(w, vlessLink)
			return
		}

		http.NotFound(w, r)
	})

	fmt.Printf("tunx container listening on :%s\n", port)
	return http.ListenAndServe(":"+port, mux)
}

func handleVLESS(ws *wsConn, expectedUUID [16]byte) {
	defer ws.Close()

	firstFrame, err := ws.ReadFrame()
	if err != nil || len(firstFrame) < 24 {
		return
	}
	version := firstFrame[0]
	for i := 0; i < 16; i++ {
		if firstFrame[1+i] != expectedUUID[i] {
			return
		}
	}

	addonLen := int(firstFrame[17])
	idx := 19 + addonLen
	if len(firstFrame) < idx+3 {
		return
	}

	port := binary.BigEndian.Uint16(firstFrame[idx : idx+2])
	idx += 2
	atyp := firstFrame[idx]
	idx++

	var host string
	switch atyp {
	case 1: // IPv4
		if len(firstFrame) < idx+4 {
			return
		}
		host = net.IP(firstFrame[idx : idx+4]).String()
		idx += 4
	case 2: // Domain
		if len(firstFrame) < idx+1 {
			return
		}
		dlen := int(firstFrame[idx])
		idx++
		if len(firstFrame) < idx+dlen {
			return
		}
		host = string(firstFrame[idx : idx+dlen])
		idx += dlen
	case 3: // IPv6
		if len(firstFrame) < idx+16 {
			return
		}
		host = net.IP(firstFrame[idx : idx+16]).String()
		idx += 16
	default:
		return
	}

	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	remote, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer remote.Close()

	if _, err := ws.Write([]byte{version, 0}); err != nil {
		return
	}
	if idx < len(firstFrame) {
		if _, err := remote.Write(firstFrame[idx:]); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, ws)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(ws, remote)
		done <- struct{}{}
	}()
	<-done
}

func parseUUIDBytes(u string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(u), "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("expected 32 hex chars")
	}
	copy(out[:], b)
	return out, nil
}
