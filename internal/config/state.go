package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const RuntimeStateVersion = 1

type LinkItem struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
}

type SubItem struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// RealityPublic holds only public-facing Reality parameters safe to export to clients.
type RealityPublic struct {
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
}

// PublicMaterials carries public-only core credentials for subscription rendering and TLS renewal.
type PublicMaterials struct {
	Xray         *RealityPublic `json:"xray,omitempty"`
	VLESSEncrypt string         `json:"vless_encryption,omitempty"`
	Singbox      *RealityPublic `json:"singbox,omitempty"`
	SS2022Key    string         `json:"ss2022_key,omitempty"`
}

// ExternalTLSIdentity records the fingerprint and server name of an externally managed TLS cert.
type ExternalTLSIdentity struct {
	SHA256 string `json:"sha256,omitempty"`
	Name   string `json:"name,omitempty"`
}

// RenewalSnapshot stores TLS renewal inputs inside state.json without private keys or tokens.
type RenewalSnapshot struct {
	Config    Config               `json:"config"`
	IP        string               `json:"ip"`
	Materials PublicMaterials      `json:"materials"`
	External  *ExternalTLSIdentity `json:"external,omitempty"`
}

// RuntimeState stores the structured output of the latest deployment in ~/.tunx/state.json.
// UI, status, and renewal commands read this directly instead of scraping jh.txt or keeping separate snapshots.
type RuntimeState struct {
	Version    int              `json:"version"`
	ServerIP   string           `json:"server_ip,omitempty"`
	ArgoDomain string           `json:"argo_domain,omitempty"`
	Links      []LinkItem       `json:"links,omitempty"`
	Subs       []SubItem        `json:"subs,omitempty"`
	Renewal    *RenewalSnapshot `json:"renewal,omitempty"`
	UpdatedAt  string           `json:"updated_at,omitempty"`
}

func StateFilePath(baseDir string) string {
	return filepath.Join(baseDir, "state.json")
}

func LoadRuntimeState(baseDir string) (*RuntimeState, error) {
	data, err := os.ReadFile(StateFilePath(baseDir))
	if err != nil {
		return nil, err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func SaveRuntimeState(baseDir string, st *RuntimeState) error {
	if st == nil {
		return nil
	}
	cp := *st
	if cp.Version == 0 {
		cp.Version = RuntimeStateVersion
	}
	if cp.UpdatedAt == "" {
		cp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(StateFilePath(baseDir), append(data, '\n'), 0o600)
}
