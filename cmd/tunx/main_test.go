package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunx/internal/config"
)

func TestWriteValidatedConfigPreservesExtension(t *testing.T) {
	dir := t.TempDir()
	var validatedPath string

	dst, err := writeValidatedConfig(dir, "xr.json", map[string]any{"ok": true}, func(tmpPath string) error {
		validatedPath = tmpPath
		if filepath.Ext(tmpPath) != ".json" {
			t.Fatalf("expected temp config path %q to preserve .json extension", tmpPath)
		}
		if !strings.HasPrefix(filepath.Base(tmpPath), "xr.tmp.") {
			t.Fatalf("unexpected temp file name: %q", filepath.Base(tmpPath))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("writeValidatedConfig failed: %v", err)
	}
	if dst != filepath.Join(dir, "xr.json") {
		t.Fatalf("dst = %q, want %q", dst, filepath.Join(dir, "xr.json"))
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("expected destination file %q to exist: %v", dst, err)
	}
	if _, err := os.Stat(validatedPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %q to be renamed away", validatedPath)
	}
}

func TestWriteValidatedConfigCleansUpOnValidationError(t *testing.T) {
	dir := t.TempDir()
	var validatedPath string

	_, err := writeValidatedConfig(dir, "xr.json", map[string]any{"ok": false}, func(tmpPath string) error {
		validatedPath = tmpPath
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("expected validation error")
	}
	if _, statErr := os.Stat(validatedPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected temp file %q to be removed on error", validatedPath)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "xr.json")); !os.IsNotExist(statErr) {
		t.Fatalf("did not expect xr.json to be created on validation failure")
	}
}

func TestNeedsAutoSNI(t *testing.T) {
	if needsAutoSNI(nil) {
		t.Fatal("expected false for nil config")
	}
	if needsAutoSNI(&config.Config{Ports: map[config.ProtoKey]int{config.ProtoSSPT: 8448, config.ProtoSOPT: 1080}}) {
		t.Fatal("expected false for non-TLS/non-Reality protocols")
	}
	for _, k := range []config.ProtoKey{config.ProtoVLPT, config.ProtoHYPT, config.ProtoTUPT, config.ProtoANPT} {
		if !needsAutoSNI(&config.Config{Ports: map[config.ProtoKey]int{k: 8443}}) {
			t.Fatalf("expected true for protocol %s", k)
		}
	}
}
