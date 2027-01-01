package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMenuLanguage(t *testing.T) {
	dir := t.TempDir()
	for _, want := range []language{"en", "zh", "en"} {
		got := menuLanguage(dir)
		if got != want {
			t.Fatalf("language %q, want %q", got, want)
		}
		if err := got.toggle(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "language"), []byte("unknown"), 0600); err != nil {
		t.Fatal(err)
	}
	if menuLanguage(dir) != "en" {
		t.Fatal("expected English fallback")
	}
}

func TestMenuDeployment(t *testing.T) {
	for _, l := range []language{"en", "zh"} {
		called := false
		apply := func() error { called = true; return nil }
		fresh := menuItems(nil, l, true, apply)
		existing := menuItems(nil, l, false, apply)
		if fresh[0].title == existing[0].title || !existing[0].confirm {
			t.Fatal("expected distinct, confirmed deployment action")
		}
		if err := existing[0].run(); err != nil || !called {
			t.Fatal("saved configuration was not applied")
		}
	}
}
