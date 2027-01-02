package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadTCP(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "net"), 0700); err != nil {
		t.Fatal(err)
	}
	tcp := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1",
		"   1: 0100007F:01BB 0100007F:C350 01 00000000:00000000 00:00000000 00000000 0 0 2",
		"   2: 0A00000A:01BB 04030201:C351 01 00000000:00000000 00:00000000 00000000 0 0 3",
		"   3: 0A00000A:01BB 04030201:C352 01 00000000:00000000 00:00000000 00000000 0 0 4",
		"   4: 0A00000A:01BB 08080808:C353 03 00000000:00000000 00:00000000 00000000 0 0 5",
		"   5: 0A00000A:01BB 08080808:C354 06 00000000:00000000 00:00000000 00000000 0 0 6",
	}, "\n")
	tcp6 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:01BB 0000000000000000FFFF000004030201:C355 01 00000000:00000000 00:00000000 00000000 0 0 7",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "net/tcp"), []byte(tcp), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "net/tcp6"), []byte(tcp6), 0600); err != nil {
		t.Fatal(err)
	}

	var s securityStatus
	s.readTCP(dir)
	if s.established != 4 || s.synRecv != 1 || s.timeWait != 1 {
		t.Fatalf("unexpected TCP counts: %+v", s)
	}
	if s.maxIP != "1.2.3.4" || s.maxIPConns != 3 {
		t.Fatalf("expected top IP 1.2.3.4 with 3 conns, got %q (%d)", s.maxIP, s.maxIPConns)
	}
}

func TestParseSSHLog(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 30, 0, 0, time.UTC)
	log := strings.Join([]string{
		"2027-01-02T08:00:00Z host sshd[10]: Failed password for root from 198.51.100.1 port 2222 ssh2",
		"2027-01-02T09:45:00Z host sshd[11]: Failed password for root from 198.51.100.2 port 2223 ssh2",
		"2027-01-02T10:05:00Z host sshd[12]: Invalid user admin from 198.51.100.2 port 2224",
		"Jan  2 10:15:00 host sshd[13]: Connection closed by authenticating user root 203.0.113.9 port 3333 [preauth]",
		"Jan  2 10:20:00 host sshd[14]: Accepted publickey for root from 203.0.113.10 port 4444 ssh2",
	}, "\n")

	var s securityStatus
	s.parseSSHLog(log, now)
	if s.sshFailed1h != 3 {
		t.Fatalf("expected 3 failures in last 1h, got %d", s.sshFailed1h)
	}
	if s.sshTopIP != "198.51.100.2" || s.sshTopCount != 2 {
		t.Fatalf("expected top SSH IP 198.51.100.2 (2), got %q (%d)", s.sshTopIP, s.sshTopCount)
	}
}

func TestSecurityEvaluateAndDashboard(t *testing.T) {
	s := securityStatus{sshChecked: true, sshFailed1h: 120, sshTopIP: "198.51.100.2", synRecv: 5, established: 12}
	s.evaluate()
	if s.level != secAttack {
		t.Fatalf("expected secAttack, got %v", s.level)
	}

	s2 := securityStatus{synRecv: 40}
	s2.evaluate()
	if s2.level != secWarn {
		t.Fatalf("expected secWarn, got %v", s2.level)
	}

	d := &dashboard{
		nodes: []string{"VLESS Reality\t443"},
		cores: []string{"xray"},
		sec:   s,
	}
	items := menuItems(nil, "zh", false, func() error { return nil })
	frame := renderMenu(d, "", items, "zh", 0, 140, 36)
	if !strings.Contains(frame, "安全状态") || !strings.Contains(frame, "SSH 爆破") {
		t.Fatalf("expected security box in tall dashboard:\n%s", frame)
	}
}
