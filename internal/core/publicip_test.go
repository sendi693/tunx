package core

import (
	"context"
	"testing"
)

func TestDetectPublicIPRejectsInvalidOverride(t *testing.T) {
	t.Setenv("SERVER_IP", "not-an-ip")
	if ip, err := DetectPublicIP(context.Background(), "4"); err == nil ||
		ip != "" {
		t.Fatalf("expected invalid override to fail, got %q, %v", ip, err)
	}
}
