package engine

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"tunx/internal/config"
	"tunx/internal/core"
)

// Restore only deployment inputs. Never install a program, completion script,
// service definition or generated runtime state from a snapshot.
func restoreInputs() map[string]bool {
	allowed := map[string]bool{}
	for _, name := range strings.Fields("tunx.json uuid sskey obfs_hy2 cert.crt private.key warp_priv warp_v6 warp_res ym_vl_re cdnym xrk/private_key xrk/public_key xrk/short_id xrk/dekey xrk/enkey sbk/private_key sbk/public_key sbk/short_id") {
		allowed[name] = true
	}
	for _, s := range config.AllProtocolSpecs {
		if s.NeedsPass {
			allowed["pass_"+string(s.Key)] = true
		}
		if s.NeedsUser {
			allowed["user_"+string(s.Key)] = true
		}
	}
	return allowed
}

func readSnapshot(file string) (map[string][]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	// Bound the entire stream, including skipped binaries and trailing padding.
	stream := &io.LimitedReader{R: gz, N: 2 << 30}
	tr := tar.NewReader(stream)
	allowed := restoreInputs()
	files := map[string][]byte{}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if count >= 10000 || !filepath.IsLocal(h.Name) || strings.Contains(h.Name, "\\") || path.Clean(h.Name) != strings.TrimSuffix(h.Name, "/") {
			return nil, errors.New("unsafe backup entry")
		}
		if !allowed[h.Name] {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size > 1<<20 || files[h.Name] != nil {
			return nil, errors.New("invalid backup input")
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[h.Name] = data
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return nil, err
	}
	if stream.N == 0 || len(files["tunx.json"]) == 0 || len(files["uuid"]) == 0 {
		return nil, errors.New("oversized or incomplete deployment backup")
	}
	return files, nil
}

// Check a copy because config resolution can initialize local secrets.
func CheckSnapshot(files map[string][]byte) (*config.Config, error) {
	tmp, err := os.MkdirTemp("", "tunx-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	allowed := restoreInputs()
	for name, data := range files {
		if !allowed[name] {
			return nil, errors.New("invalid configuration input")
		}
		dst := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			return nil, err
		}
	}
	fc, err := config.LoadFileConfig(tmp)
	if err != nil {
		return nil, err
	}
	for name := range fc.Protocols {
		if _, ok := config.FriendlyToProtoKey[name]; !ok {
			return nil, errors.New("unknown protocol in configuration")
		}
	}
	cfg, err := config.InitBaseConfig(tmp, nil)
	if err != nil {
		return nil, err
	}
	if err := config.ApplyFileConfigWithEnv(cfg, fc, nil); err != nil {
		return nil, err
	}
	if len(cfg.Ports) == 0 {
		return nil, errors.New("no enabled nodes")
	}
	if err := config.ValidateConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// RestoreDeployment returns the pre-restore snapshot even if installation fails.
func RestoreDeployment(dir, file string) (string, error) {
	files, err := readSnapshot(file)
	if err != nil {
		return "", err
	}
	if _, err := CheckSnapshot(files); err != nil {
		return "", errors.New("backup configuration failed validation")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	lock, err := LockDeployment(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	old := map[string][]byte{}
	names := []string{}
	for name := range files {
		dst := filepath.Join(dir, name)
		parent := filepath.Dir(dst)
		if info, e := os.Lstat(parent); e == nil && !info.IsDir() {
			return "", errors.New("unsafe restore directory")
		} else if e != nil && !os.IsNotExist(e) {
			return "", e
		}
		if info, e := os.Lstat(dst); e == nil {
			if !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return "", errors.New("unsafe restore destination")
			}
			data, e := os.ReadFile(dst)
			if e != nil {
				return "", e
			}
			old[name] = data
		} else if !os.IsNotExist(e) {
			return "", e
		}
		if name != "tunx.json" {
			names = append(names, name)
		}
	}
	names = append(names, "tunx.json")
	backup, err := core.BackupDeployment(dir, "")
	if err != nil {
		return "", err
	}
	for i, name := range names {
		dst := filepath.Join(dir, name)
		err = os.MkdirAll(filepath.Dir(dst), 0700)
		if err == nil {
			err = config.WriteFileAtomic(dst, files[name], 0600)
		}
		if err != nil {
			for _, key := range names[:i] {
				p := filepath.Join(dir, key)
				if data, ok := old[key]; ok {
					err = errors.Join(err, config.WriteFileAtomic(p, data, 0600))
				} else {
					err = errors.Join(err, os.Remove(p))
				}
			}
			return backup, fmt.Errorf("restore failed: %w", err)
		}
	}
	return backup, nil
}
