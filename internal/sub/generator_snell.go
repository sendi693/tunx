package sub

import (
	"tunx/internal/config"
)

func (out *nodeOutputs) addSnell(p buildParams) {
	port := p.cfg.Ports[config.ProtoSNPT]
	if port <= 0 {
		return
	}
	name := p.prefix + "snell-v6"
	psk := cred(p.cfg.Passwords, config.ProtoSNPT, p.cfg.UUID)
	mode, err := config.NormalizeSnellMode(p.cfg.SnellMode)
	if err != nil {
		mode = config.DefaultSnellMode
	}

	out.emitSnellEndpoint(NodeEndpoint{
		Name:         name,
		Protocol:     "snell",
		Server:       p.serverIP,
		Host:         p.host,
		Port:         port,
		Password:     psk,
		SnellVersion: 6,
		SnellMode:    mode,
		Transport:    TransportSpec{Type: "tcp"},
		Security:     SecuritySpec{Type: "none"},
	})
}
