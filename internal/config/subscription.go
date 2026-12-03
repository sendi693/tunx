package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ReadSubscriptionPort resolves the port without provisioning deployment files.
func ReadSubscriptionPort(baseDir string) (int, error) {
	envEnabled := os.Getenv("sub") == "y"
	if envEnabled {
		if raw := strings.TrimSpace(os.Getenv("subpt")); raw != "" {
			port, err := strconv.Atoi(raw)
			if err != nil || port < 1 || port > 65535 {
				return 0, fmt.Errorf("invalid subscription port %q", raw)
			}
			return port, nil
		}
	}
	fc, err := LoadFileConfig(baseDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("read subscription settings: %w", err)
	}
	if fc != nil && fc.Subscription.Enabled && !envEnabled &&
		fc.Subscription.Port != 0 {
		if fc.Subscription.Port < 1 || fc.Subscription.Port > 65535 {
			return 0, fmt.Errorf(
				"invalid subscription port %d",
				fc.Subscription.Port,
			)
		}
		return fc.Subscription.Port, nil
	}
	if envEnabled || (fc != nil && fc.Subscription.Enabled) {
		if port, err := strconv.Atoi(readFileTrim(filepath.Join(baseDir, "subport.log"))); err == nil &&
			port >= 1 &&
			port <= 65535 {
			return port, nil
		}
	}
	return 18080, nil
}
