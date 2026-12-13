package core

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SelfUpdate downloads, verifies, smoke-tests, and atomically replaces targetBin.
// It returns updated=false when targetBin already matches the downloaded binary.
func SelfUpdate(baseDir, targetBin string) (bool, error) {
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return false, err
	}
	if targetBin == "" {
		targetBin = filepath.Join(baseDir, "tunx")
	}

	var updated bool
	err := withCoreLock(baseDir, "tunx", func() error {
		arch, err := Arch()
		if err != nil {
			return err
		}
		assetName := fmt.Sprintf("tunx-linux-%s", arch)
		expectedSHA := strings.TrimSpace(os.Getenv("TUNX_BIN_SHA256"))

		url := strings.TrimSpace(os.Getenv("TUNX_BIN_URL"))
		checksumAsset := assetName
		if url != "" {
			if base := filepath.Base(url); base != "" && base != "." &&
				base != "/" {
				checksumAsset = base
			}
		} else {
			repo := strings.TrimSpace(os.Getenv("TUNX_REPO"))
			if repo == "" {
				return fmt.Errorf("TUNX_REPO or TUNX_BIN_URL must be set to self-update tunx")
			}
			if ghURL, ghSHA, ghErr := fetchGitHubAsset(repo, func(name string) bool { return name == assetName }); ghErr == nil {
				url = ghURL
				if expectedSHA == "" {
					expectedSHA = ghSHA
				}
			} else {
				url = fmt.Sprintf("https://github.com/%s/releases/latest/download/%s", repo, assetName)
			}
		}

		tmpDL, actualSHA, err := downloadToTempWithSHA256(baseDir, url)
		if err != nil {
			return fmt.Errorf("download tunx: %w", err)
		}
		defer os.Remove(tmpDL)

		if expectedSHA == "" {
			if shaBytes, shaErr := httpGetBytes(url + ".sha256"); shaErr == nil {
				expectedSHA = parseChecksumText(string(shaBytes), checksumAsset)
				if expectedSHA == "" && checksumAsset != assetName {
					expectedSHA = parseChecksumText(string(shaBytes), assetName)
				}
			}
		}
		if err := verifyHexChecksum("tunx", "TUNX_BIN_SHA256", actualSHA, expectedSHA); err != nil {
			return err
		}

		stage, err := os.MkdirTemp(baseDir, ".tunx-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)

		candidate := filepath.Join(stage, "tunx")
		if err := os.Rename(tmpDL, candidate); err != nil {
			return err
		}
		if err := os.Chmod(candidate, 0o700); err != nil {
			return err
		}
		if out, err := exec.Command(candidate, "version").CombinedOutput(); err != nil {
			return fmt.Errorf(
				"candidate tunx smoke check failed: %w (%s)",
				err,
				strings.TrimSpace(string(out)),
			)
		}

		targetExists := false
		if targetHash, err := coreBinaryHash(targetBin); err == nil {
			targetExists = true
			candidateHash, err := coreBinaryHash(candidate)
			if err != nil {
				return err
			}
			if targetHash == candidateHash {
				updated = false
				return nil
			}
		} else if !os.IsNotExist(err) {
			return err
		}

		if targetExists {
			if err := backupPreviousBinary(stage, targetBin); err != nil {
				return fmt.Errorf("backup previous tunx: %w", err)
			}
		}

		if err := os.Rename(candidate, targetBin); err != nil {
			return err
		}
		updated = true
		return nil
	})
	return updated, err
}

func backupPreviousBinary(stage, targetBin string) error {
	previousStage := filepath.Join(stage, "previous")
	if err := os.Link(targetBin, previousStage); err != nil {
		if copyErr := copyFile(targetBin, previousStage, 0o700); copyErr != nil {
			return copyErr
		}
	}
	return os.Rename(previousStage, targetBin+".previous")
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

// SelfRollback validates targetBin+".previous" and atomically restores it over targetBin.
func SelfRollback(baseDir, targetBin string) error {
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return err
	}
	if targetBin == "" {
		targetBin = filepath.Join(baseDir, "tunx")
	}

	return withCoreLock(baseDir, "tunx", func() error {
		previous := targetBin + ".previous"
		if _, err := os.Stat(previous); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf(
					"no previous tunx binary available at %s",
					previous,
				)
			}
			return err
		}
		if out, err := exec.Command(previous, "version").CombinedOutput(); err != nil {
			return fmt.Errorf(
				"previous tunx smoke check failed: %w (%s)",
				err,
				strings.TrimSpace(string(out)),
			)
		}
		return os.Rename(previous, targetBin)
	})
}

// BackupDeployment archives baseDir into <outDir>/tunx-backup-<rand>/deployment.tar.gz.
// Transient *.pid, *.lock, .update.*, and .*-upgrade-* entries are excluded.
func BackupDeployment(baseDir, outDir string) (string, error) {
	if _, err := os.Stat(baseDir); err != nil {
		return "", err
	}
	if outDir == "" {
		outDir = filepath.Dir(baseDir)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", err
	}

	snapshotDir, err := os.MkdirTemp(outDir, "tunx-backup-")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(snapshotDir)
		}
	}()
	if err := os.Chmod(snapshotDir, 0o700); err != nil {
		return "", err
	}

	archivePath := filepath.Join(snapshotDir, "deployment.tar.gz")
	outFile, err := os.OpenFile(
		archivePath,
		os.O_CREATE|os.O_WRONLY|os.O_TRUNC,
		0o600,
	)
	if err != nil {
		return "", err
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		_ = outFile.Close()
		return "", err
	}
	absSnapshot, _ := filepath.Abs(snapshotDir)

	gw := gzip.NewWriter(outFile)
	tw := tar.NewWriter(gw)

	walkErr := filepath.WalkDir(
		absBase,
		func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == absBase {
				return nil
			}
			if absSnapshot != "" && path == absSnapshot {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}

			name := d.Name()
			if d.IsDir() && isExcludedBackupDir(name) {
				return filepath.SkipDir
			}
			if !d.IsDir() && isExcludedBackupFile(name) {
				return nil
			}

			rel, err := filepath.Rel(absBase, path)
			if err != nil {
				return err
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}

			var linkTarget string
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, err = os.Readlink(path)
				if err != nil {
					return err
				}
			}

			hdr, err := tar.FileInfoHeader(info, linkTarget)
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}

			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			return errors.Join(copyErr, closeErr)
		},
	)

	twErr := tw.Close()
	gwErr := gw.Close()
	fileErr := outFile.Close()
	if err := errors.Join(walkErr, twErr, gwErr, fileErr); err != nil {
		return "", err
	}

	cleanup = false
	return archivePath, nil
}

func isExcludedBackupDir(name string) bool {
	if strings.HasPrefix(name, ".update.") {
		return true
	}
	if strings.HasPrefix(name, ".") && strings.Contains(name, "-upgrade-") {
		return true
	}
	return false
}

func isExcludedBackupFile(name string) bool {
	return (strings.HasPrefix(name, "ui-login-") && strings.HasSuffix(name, ".txt")) || strings.HasSuffix(name, ".pid") || strings.HasSuffix(name, ".lock")
}
