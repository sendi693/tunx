package sap

import "testing"

func TestLoadAccountsFromEnv(t *testing.T) {
	t.Setenv("CF_USERNAMES", "user1@example.com user2@example.com")
	t.Setenv("CF_PASSWORDS", "p1 p2")
	t.Setenv("REGIONS", "sg jp-a")
	t.Setenv("UUIDS", "u1 u2")
	t.Setenv("APP_NAMES", "no custom-app")

	accs, err := LoadAccountsFromEnv()
	if err != nil {
		t.Fatalf("LoadAccountsFromEnv failed: %v", err)
	}
	if len(accs) != 2 {
		t.Fatalf("expected 2 accounts, got %d", len(accs))
	}
	if accs[0].AppName != "sap-sg-user1-example-com" {
		t.Fatalf("unexpected generated app name: %s", accs[0].AppName)
	}
	if accs[1].AppName != "custom-app" || accs[1].Region != "JP-A" {
		t.Fatalf("unexpected second account: %+v", accs[1])
	}
}
