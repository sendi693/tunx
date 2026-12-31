package engine

import (
	"fmt"
	"os"
	"path/filepath"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/hysteria"
	"tunx/internal/naive"
	"tunx/internal/singbox"
	"tunx/internal/snell"
	"tunx/internal/xray"
)

type deployContext struct {
	cfg         *config.Config
	certPath    string
	keyPath     string
	bins        map[string]string
	hy2Bridge   *hysteria.Bridge
	naiveBridge *naive.Bridge
	materials   config.PublicMaterials
}

// CoreDriver encapsulates binary provisioning, config rendering/validation,
// and service startup for a single proxy core.
type CoreDriver interface {
	ID() string
	Unit() string
	BinName() string
	ConfigFile() string
	Enabled(dc *deployContext) bool
	EnsureBinary(baseDir string) (string, error)
	Apply(dc *deployContext) error
	StartFromDisk(baseDir string, fc *config.FileConfig) error
}

func coreDrivers() []CoreDriver {
	return []CoreDriver{
		xrayDriver{},
		singboxDriver{},
		hysteriaDriver{},
		snellDriver{},
		naiveDriver{},
	}
}

type xrayDriver struct{}

func (xrayDriver) ID() string         { return "xray" }
func (xrayDriver) Unit() string       { return "xr" }
func (xrayDriver) BinName() string    { return "xray" }
func (xrayDriver) ConfigFile() string { return "xr.json" }
func (xrayDriver) Enabled(dc *deployContext) bool {
	return dc.cfg.HasXray()
}
func (xrayDriver) EnsureBinary(baseDir string) (string, error) {
	return core.EnsureXray(baseDir, false)
}
func (xrayDriver) Apply(dc *deployContext) error {
	bin := dc.bins["xray"]
	keys, err := xray.EnsureKeys(dc.cfg, bin)
	if err != nil {
		return err
	}
	dc.materials.Xray = &config.RealityPublic{
		PublicKey: keys.PublicKey,
		ShortID:   keys.ShortID,
	}
	dc.materials.VLESSEncrypt = keys.Encryption

	doc := xray.BuildConfig(dc.cfg, keys, dc.certPath, dc.keyPath)
	cfgPath, err := WriteValidatedConfig(
		dc.cfg.BaseDir,
		"xr.json",
		doc,
		func(tmpPath string) error {
			return core.ValidateConfig(bin, tmpPath, "xray")
		},
	)
	if err != nil {
		return err
	}
	if err := core.StartService("xr", bin, []string{"run", "-c", cfgPath}); err != nil {
		return err
	}
	fmt.Println("[OK] Xray-core started:", cfgPath)
	return nil
}
func (xrayDriver) StartFromDisk(baseDir string, _ *config.FileConfig) error {
	return core.StartService("xr", filepath.Join(baseDir, "xray"), []string{"run", "-c", filepath.Join(baseDir, "xr.json")})
}

type singboxDriver struct{}

func (singboxDriver) ID() string         { return "singbox" }
func (singboxDriver) Unit() string       { return "sb" }
func (singboxDriver) BinName() string    { return "sing-box" }
func (singboxDriver) ConfigFile() string { return "sb.json" }
func (singboxDriver) Enabled(dc *deployContext) bool {
	return dc.cfg.HasSingbox() || dc.hy2Bridge != nil || dc.naiveBridge != nil
}
func (singboxDriver) EnsureBinary(baseDir string) (string, error) {
	return core.EnsureSingbox(baseDir, false)
}
func (singboxDriver) Apply(dc *deployContext) error {
	bin := dc.bins["singbox"]
	keys, err := singbox.EnsureKeys(dc.cfg, bin)
	if err != nil {
		return err
	}
	dc.materials.Singbox = &config.RealityPublic{
		PublicKey: keys.PublicKey,
		ShortID:   keys.ShortID,
	}
	dc.materials.SS2022Key = keys.SS2022Key

	var bridges []singbox.BridgeInbound
	if dc.hy2Bridge != nil {
		bridges = append(bridges, singbox.BridgeInbound{
			Tag:      "hy2-warp",
			Port:     dc.hy2Bridge.Port,
			Username: hysteria.Username,
			Password: dc.hy2Bridge.Password,
		})
	}
	if dc.naiveBridge != nil {
		bridges = append(bridges, singbox.BridgeInbound{
			Tag:      "naive-warp",
			Port:     dc.naiveBridge.Port,
			Username: naive.BridgeUsername,
			Password: dc.naiveBridge.Password,
		})
	}
	doc, err := singbox.BuildConfigWithBridges(dc.cfg, keys, dc.certPath, dc.keyPath, bridges)
	if err != nil {
		return err
	}
	cfgPath, err := WriteValidatedConfig(
		dc.cfg.BaseDir,
		"sb.json",
		doc,
		func(tmpPath string) error {
			return core.ValidateConfig(bin, tmpPath, "sing-box")
		},
	)
	if err != nil {
		return err
	}
	if err := core.StartService("sb", bin, []string{"run", "-c", cfgPath}); err != nil {
		return err
	}
	fmt.Println("[OK] Sing-box started:", cfgPath)
	return nil
}
func (singboxDriver) StartFromDisk(baseDir string, _ *config.FileConfig) error {
	return core.StartService("sb", filepath.Join(baseDir, "sing-box"), []string{"run", "-c", filepath.Join(baseDir, "sb.json")})
}

type hysteriaDriver struct{}

func (hysteriaDriver) ID() string         { return "hysteria2" }
func (hysteriaDriver) Unit() string       { return "tunx-hy2" }
func (hysteriaDriver) BinName() string    { return "hysteria2" }
func (hysteriaDriver) ConfigFile() string { return "hy2.yaml" }
func (hysteriaDriver) Enabled(dc *deployContext) bool {
	return dc.cfg.HasHysteria2()
}
func (hysteriaDriver) EnsureBinary(baseDir string) (string, error) {
	return core.EnsureHysteria2(baseDir, false)
}
func (hysteriaDriver) Apply(dc *deployContext) error {
	hyDoc, err := hysteria.BuildConfig(dc.cfg, dc.certPath, dc.keyPath, dc.hy2Bridge)
	if err != nil {
		return err
	}
	hyPath := filepath.Join(dc.cfg.BaseDir, "hy2.yaml")
	if err := config.WriteFileAtomic(hyPath, hyDoc, 0o600); err != nil {
		return err
	}
	if err := StartHysteria2(dc.cfg.BaseDir, dc.cfg.HY2Realtime, dc.cfg.Ports[config.ProtoHYPT], config.EffectiveHY2JumpPorts(dc.cfg)); err != nil {
		return err
	}
	fmt.Println("[OK] Hysteria2 started:", hyPath)
	return nil
}
func (hysteriaDriver) StartFromDisk(baseDir string, fc *config.FileConfig) error {
	hy2Port := 0
	hy2Jump := ""
	realtime := false
	if fc != nil {
		realtime = fc.HY2Realtime
		hy2Port = fc.Protocols["hysteria2"]
		if hy2Port > 0 {
			hy2Jump = config.EffectiveHY2JumpPorts(&config.Config{
				Ports:      map[config.ProtoKey]int{config.ProtoHYPT: hy2Port},
				HYJumpPort: fc.HY2JumpPorts,
			})
		}
	}
	return StartHysteria2(baseDir, realtime, hy2Port, hy2Jump)
}

type snellDriver struct{}

func (snellDriver) ID() string         { return "snell" }
func (snellDriver) Unit() string       { return "snell" }
func (snellDriver) BinName() string    { return "snell-server" }
func (snellDriver) ConfigFile() string { return "snell.conf" }
func (snellDriver) Enabled(dc *deployContext) bool {
	return dc.cfg.HasSnell()
}
func (snellDriver) EnsureBinary(baseDir string) (string, error) {
	return core.EnsureSnell(baseDir, false)
}
func (snellDriver) Apply(dc *deployContext) error {
	snellConf, err := snell.BuildConfig(dc.cfg)
	if err != nil {
		return err
	}
	snellCfg := filepath.Join(dc.cfg.BaseDir, "snell.conf")
	if err := config.WriteFileAtomic(snellCfg, []byte(snellConf), 0o600); err != nil {
		return err
	}
	if err := core.StartService("snell", dc.bins["snell"], []string{"-c", snellCfg}); err != nil {
		return err
	}
	fmt.Println("[OK] Snell v6 started:", snellCfg)
	return nil
}
func (snellDriver) StartFromDisk(baseDir string, _ *config.FileConfig) error {
	return core.StartService("snell", filepath.Join(baseDir, "snell-server"), []string{"-c", filepath.Join(baseDir, "snell.conf")})
}

type naiveDriver struct{}

func (naiveDriver) ID() string         { return "naive" }
func (naiveDriver) Unit() string       { return "tunx-naive" }
func (naiveDriver) BinName() string    { return "caddy" }
func (naiveDriver) ConfigFile() string { return naive.ConfigFileName }
func (naiveDriver) Enabled(dc *deployContext) bool {
	return dc.cfg.HasNaive()
}
func (naiveDriver) EnsureBinary(baseDir string) (string, error) {
	return core.EnsureCaddy(baseDir, false)
}
func (naiveDriver) Apply(dc *deployContext) error {
	if err := naive.EnsureCoverSite(dc.cfg.BaseDir); err != nil {
		return err
	}
	naiveText, err := naive.BuildConfig(dc.cfg, dc.certPath, dc.keyPath, dc.naiveBridge)
	if err != nil {
		return err
	}
	bin := dc.bins["naive"]
	naiveCfg, err := WriteValidatedContent(
		dc.cfg.BaseDir,
		naive.ConfigFileName,
		[]byte(naiveText),
		func(tmpPath string) error {
			return core.ValidateConfig(bin, tmpPath, "caddy")
		},
	)
	if err != nil {
		return err
	}
	if err := core.StartService("tunx-naive", bin, naive.Args(naiveCfg)); err != nil {
		return err
	}
	fmt.Println("[OK] Naive server (Caddy forwardproxy) started:", naiveCfg)
	return nil
}
func (naiveDriver) StartFromDisk(baseDir string, _ *config.FileConfig) error {
	caddyCfg := naive.ConfigPath(baseDir)
	return core.StartService("tunx-naive", filepath.Join(baseDir, "caddy"), naive.Args(caddyCfg))
}

func stopAndRemoveDriver(baseDir string, d CoreDriver) {
	core.StopService(d.Unit(), filepath.Join(baseDir, d.BinName()))
	_ = os.Remove(filepath.Join(baseDir, d.ConfigFile()))
}
