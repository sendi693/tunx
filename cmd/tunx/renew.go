package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"tunx/internal/config"
	"tunx/internal/core"
	"tunx/internal/naive"
	"tunx/internal/platform"
	"tunx/internal/singbox"
	"tunx/internal/sub"
	"tunx/internal/xray"
)

const renewalFile = "renewal.json"

// Retain the deployed subscription inputs, including the selected public IP.
// A background check must not rediscover the IP or generate new credentials.
type renewalState struct {
	Config   config.Config
	IP       string
	XR       *xray.Keys
	SB       *singbox.Keys
	External *externalIdentity `json:",omitempty"`
}

func lockDeployment(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".deploy.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = platform.LockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func startRenewal(dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return core.StartService("tunx-renew", exe, []string{"renew-daemon", dir})
}

func configureRenewal(c *config.Config, ip string, xr *xray.Keys, sb *singbox.Keys, external *externalIdentity) error {
	path := filepath.Join(c.BaseDir, renewalFile)
	if !c.UsesTLSCertificate() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		core.StopService("tunx-renew", " renew-daemon "+c.BaseDir)
		return nil
	}
	state := renewalState{Config: *c, IP: ip, External: external}
	state.Config.WarpPriv = ""
	state.Config.ArgoToken = ""
	if xr != nil {
		state.XR = &xray.Keys{PublicKey: xr.PublicKey, ShortID: xr.ShortID, Encryption: xr.Encryption}
	}
	if sb != nil {
		state.SB = &singbox.Keys{PublicKey: sb.PublicKey, ShortID: sb.ShortID, SS2022Key: sb.SS2022Key}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err = config.WriteFileAtomic(path, data, 0600); err != nil {
		return err
	}
	if c.DisableRenewal {
		core.StopService("tunx-renew", " renew-daemon "+c.BaseDir)
		return nil
	}
	return startRenewal(c.BaseDir)
}

func runRenewal(ctx context.Context, daemon bool) error {
	dir, err := config.BaseDir()
	if err != nil {
		return err
	}
	if daemon && (len(os.Args) != 3 || os.Args[2] != dir) {
		return fmt.Errorf("renewal directory does not match HOME")
	}
	interval := 24 * time.Hour
	if daemon {
		data, err := os.ReadFile(filepath.Join(dir, renewalFile))
		if err != nil {
			return err
		}
		var s renewalState
		if err = json.Unmarshal(data, &s); err != nil {
			return err
		}
		if s.External != nil {
			interval = 5 * time.Minute
		}
	}
	for {
		err := checkRenewal(ctx, dir, daemon)
		if !daemon {
			return err
		}
		msg := time.Now().UTC().Format(time.RFC3339) + " check successful"
		if err != nil {
			msg = time.Now().UTC().Format(time.RFC3339) + " " + err.Error()
			fmt.Fprintln(os.Stderr, msg)
		}
		if e := config.WriteFileAtomic(filepath.Join(dir, "renewal.log"), []byte(msg+"\n"), 0600); e != nil {
			fmt.Fprintln(os.Stderr, e)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

func checkRenewal(ctx context.Context, dir string, daemon bool) error {
	// A deployment may hold this lock while asking systemd to stop us.
	// Keep the wait cancellable so the two processes cannot deadlock.
	type acquired struct {
		f   *os.File
		err error
	}
	ready := make(chan acquired)
	go func() {
		f, err := lockDeployment(dir)
		select {
		case ready <- acquired{f, err}:
		case <-ctx.Done():
			if f != nil {
				f.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case lock := <-ready:
		if lock.err != nil {
			return lock.err
		}
		defer lock.f.Close()
	}
	data, err := os.ReadFile(filepath.Join(dir, renewalFile))
	if os.IsNotExist(err) {
		return fmt.Errorf("no TLS renewal state; run tunx up with a TLS protocol first")
	}
	if err != nil {
		return err
	}
	var s renewalState
	if err = json.Unmarshal(data, &s); err != nil {
		return err
	}
	c := &s.Config
	if c.BaseDir != dir || c.SubDir != filepath.Join(dir, "sub") || !c.UsesTLSCertificate() || (daemon && c.DisableRenewal) {
		return fmt.Errorf("invalid or disabled renewal state")
	}
	if err = config.ValidateConfig(c); err != nil {
		return err
	}
	return s.renew(ctx, time.Now(), planTLSReload)
}

func (s *renewalState) renew(ctx context.Context, now time.Time, plan func(*config.Config) (func() error, error)) error {
	c := &s.Config
	if c.TLSCert != "" || c.TLSKey != "" || s.External != nil {
		return s.syncExternal(ctx, plan)
	}
	if c.ACME == nil {
		leaf, err := core.LoadCertificate(c.CertPath())
		if err == nil && leaf.NotAfter.After(now.Add(14*24*time.Hour)) {
			fmt.Println("[OK] TLS certificate valid until", leaf.NotAfter.UTC())
			return nil
		}
	}
	stage, err := os.MkdirTemp(c.BaseDir, ".renew-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var cert, key string
	if c.ACME != nil {
		cert, key, err = obtainACME(ctx, c)
	} else {
		cert, key, err = core.EnsureSelfSignedCert(stage, c.RealitySNI)
	}
	if err != nil {
		return err
	}
	files, err := candidate(c, cert, key)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Println("[OK] TLS certificate unchanged")
		return nil
	}
	return s.publish(ctx, plan, stage, cert, key, files, nil)
}

func (s *renewalState) publish(ctx context.Context, plan func(*config.Config) (func() error, error), stage, cert, key string, files []replacement, next *externalIdentity) error {
	c := &s.Config
	tmp := *c
	tmp.ACME = nil
	tmp.BaseDir = stage
	tmp.SubDir = filepath.Join(stage, "sub")
	tmp.TLSCert = cert
	tmp.TLSKey = key
	if tmp.SubEnabled && (!filepath.IsLocal(tmp.SubID) || filepath.Base(tmp.SubID) != tmp.SubID || tmp.SubID == ".") {
		return fmt.Errorf("invalid subscription ID")
	}
	if _, err := sub.Generate(&tmp, s.XR, s.SB, s.IP); err != nil {
		return err
	}
	err := filepath.WalkDir(stage, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || path == cert || path == key {
			return nil
		}
		rel, err := filepath.Rel(stage, path)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files = append(files, replacement{filepath.Join(c.BaseDir, rel), b})
		return nil
	})
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	reload, err := plan(c)
	if err != nil {
		return err
	}
	if next != nil {
		return s.activateExternal(next, files, reload)
	}
	if err = installFiles(files, reload); err != nil {
		return err
	}
	fmt.Println("[OK] TLS certificate and subscription files updated. Refresh client subscriptions.")
	return nil
}

// Capture running consumers before replacement. Rollback must also restart
// a process which failed to come up with the candidate certificate.
func planTLSReload(c *config.Config) (func() error, error) {
	var actions []func() error
	for _, svc := range core.ManagedServiceDescriptors(c.BaseDir) {
		var start func() error
		switch svc.Key {
		case "naive":
			if !c.HasNaive() {
				continue
			}
			start = func() error { return core.StartService(svc.Unit, svc.Pattern, naive.Args(naive.ConfigPath(c.BaseDir))) }
		case "hysteria2":
			if !c.HasHysteria2() {
				continue
			}
			start = func() error {
				return startHysteria2(c.BaseDir, c.HY2Realtime, c.Ports[config.ProtoHYPT], config.EffectiveHY2JumpPorts(c))
			}
		case "xray", "singbox":
			cfg := filepath.Join(c.BaseDir, svc.Unit+".json")
			b, err := os.ReadFile(cfg)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !containsCertPath(b, c.CertPath()) {
				continue
			}
			start = func() error { return core.StartService(svc.Unit, svc.Pattern, []string{"run", "-c", cfg}) }
		default:
			continue
		}
		if !core.IsServiceRunning(svc.Unit, svc.Pattern) {
			continue
		}
		actions = append(actions, func() error {
			if err := start(); err != nil {
				return fmt.Errorf("restart %s: %w", svc.Unit, err)
			}
			time.Sleep(500 * time.Millisecond)
			if !core.IsServiceRunning(svc.Unit, svc.Pattern) {
				return fmt.Errorf("%s exited after certificate reload", svc.Unit)
			}
			return nil
		})
	}
	return func() error {
		var result error
		for _, action := range actions {
			result = errors.Join(result, action())
		}
		return result
	}, nil
}

func containsCertPath(b []byte, path string) bool {
	quoted, _ := json.Marshal(path)
	return bytes.Contains(b, quoted)
}
