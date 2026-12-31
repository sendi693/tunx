package sub

import (
	"fmt"
	"net/url"
)

// TransportSpec describes the transport layer of an exported client endpoint.
type TransportSpec struct {
	Type        string `json:"type"` // "tcp", "ws", "grpc", "httpupgrade", "xhttp"
	Path        string `json:"path,omitempty"`
	Host        string `json:"host,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Mode        string `json:"mode,omitempty"`
}

// SecuritySpec describes the transport security layer of an exported client endpoint.
type SecuritySpec struct {
	Type        string   `json:"type"` // "none", "tls", "reality"
	SNI         string   `json:"sni,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	HexPin      string   `json:"hex_pin,omitempty"`
	B64Pin      string   `json:"b64_pin,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
}

// NodeEndpoint is the protocol/transport/security-layered intermediate representation
// of a client proxy endpoint before projection into URI, Clash YAML, Surge, or sing-box JSON.
type NodeEndpoint struct {
	Name         string        `json:"name"`
	Protocol     string        `json:"protocol"`
	Server       string        `json:"server"`
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	Password     string        `json:"password,omitempty"`
	SnellVersion int           `json:"snell_version,omitempty"`
	SnellMode    string        `json:"snell_mode,omitempty"`
	Transport    TransportSpec `json:"transport"`
	Security     SecuritySpec  `json:"security"`
}

func (out *nodeOutputs) emitSnellEndpoint(ep NodeEndpoint) {
	out.endpoints = append(out.endpoints, ep)

	link := fmt.Sprintf(
		"snell://%s@%s:%d?version=%d&mode=%s#%s",
		url.User(ep.Password).String(),
		ep.Host,
		ep.Port,
		ep.SnellVersion,
		url.QueryEscape(ep.SnellMode),
		url.PathEscape(ep.Name),
	)
	out.allLinks = append(out.allLinks, link)
	out.srLinks = append(out.srLinks, link)

	surgeLine := fmt.Sprintf(
		"%s = snell, %s, %d, psk=%s, version=%d, mode=%s, reuse=true",
		ep.Name,
		ep.Server,
		ep.Port,
		ep.Password,
		ep.SnellVersion,
		ep.SnellMode,
	)
	out.surgeLines = append(out.surgeLines, surgeLine)

	out.clashProxies = append(out.clashProxies, clashProxy{
		Name:    ep.Name,
		Type:    "snell",
		Server:  ep.Server,
		Port:    ep.Port,
		PSK:     ep.Password,
		Version: ep.SnellVersion,
		Mode:    ep.SnellMode,
		UDP:     true,
		Reuse:   boolPtr(true),
	})
	out.clashNames = append(out.clashNames, ep.Name)
}
