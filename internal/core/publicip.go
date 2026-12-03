package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// DetectPublicIP resolves the address advertised in generated subscriptions.
func DetectPublicIP(ctx context.Context, family string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if raw := strings.TrimSpace(os.Getenv("SERVER_IP")); raw != "" {
		if ip := net.ParseIP(raw); ip != nil {
			return ip.String(), nil
		}
		return "", fmt.Errorf("SERVER_IP is not a valid IP address")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	endpoints := []string{"https://4.icanhazip.com", "https://icanhazip.com"}
	if family == "6" {
		endpoints = append([]string{"https://6.icanhazip.com"}, endpoints...)
	}
	var lastErr error
	for _, endpoint := range endpoints {
		ip, err := fetchIP(ctx, client, endpoint)
		if err == nil && (family != "4" || ip.To4() != nil) {
			return ip.String(), nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err == nil {
			err = fmt.Errorf("expected an IPv4 address")
		}
		lastErr = err
	}
	return "", fmt.Errorf(
		"detect public IP (set SERVER_IP to override): %w",
		lastErr,
	)
}

func fetchIP(
	ctx context.Context,
	c *http.Client,
	endpoint string,
) (net.IP, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", endpoint, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if ip == nil {
		return nil, fmt.Errorf("%s did not return an IP address", endpoint)
	}
	return ip, nil
}
