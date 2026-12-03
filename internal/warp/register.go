package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultRegURL = "https://api.cloudflareclient.com/v0a2158/reg"

// Credentials holds the WireGuard credentials returned by Cloudflare WARP registration.
type Credentials struct {
	PrivateKey string
	IPv6       string
	Reserved   []int
}

type regRequest struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	Locale       string `json:"locale"`
}

type regResponse struct {
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// Register creates a free Cloudflare WARP WireGuard account using a fresh X25519 keypair.
func Register(ctx context.Context) (*Credentials, error) {
	return registerWithEndpoint(
		ctx,
		&http.Client{Timeout: 15 * time.Second},
		defaultRegURL,
	)
}

func registerWithEndpoint(
	ctx context.Context,
	client *http.Client,
	endpoint string,
) (*Credentials, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	privB64 := base64.StdEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())

	payload, err := json.Marshal(regRequest{
		Key:    pubB64,
		TOS:    time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:  "Linux",
		Locale: "en_US",
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		endpoint,
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.11-2223")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WARP registration request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read WARP registration response: %w", err)
	}
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf(
			"WARP registration failed (HTTP %d): %s",
			resp.StatusCode,
			strings.TrimSpace(string(body)),
		)
	}

	var parsed regResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode WARP registration response: %w", err)
	}

	v6 := strings.Split(strings.TrimSpace(parsed.Config.Interface.Addresses.V6), "/")[0]
	if v6 == "" {
		return nil, fmt.Errorf("WARP registration missing IPv6 address")
	}

	cidRaw, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(parsed.Config.ClientID),
	)
	if err != nil || len(cidRaw) < 3 {
		return nil, fmt.Errorf("WARP registration invalid client_id")
	}

	return &Credentials{
		PrivateKey: privB64,
		IPv6:       v6,
		Reserved:   []int{int(cidRaw[0]), int(cidRaw[1]), int(cidRaw[2])},
	}, nil
}
