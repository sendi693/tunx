package core

import "testing"

func TestParsePortHoppingSpecs(t *testing.T) {
	specs, err := ParsePortHoppingSpecs("20000-30000, 35000 40000:40010")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"20000:30000", "35000", "40000:40010"}
	if len(specs) != len(want) {
		t.Fatalf("got %v, want %v", specs, want)
	}
	for i := range want {
		if specs[i] != want[i] {
			t.Fatalf("specs[%d] = %q, want %q", i, specs[i], want[i])
		}
	}

	for _, bad := range []string{"30000:20000", "0:100", "70000", "abc"} {
		if _, err := ParsePortHoppingSpecs(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}
