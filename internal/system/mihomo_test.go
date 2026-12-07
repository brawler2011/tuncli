package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	v, ok := ParseVersion("Mihomo Meta v1.19.34 linux amd64 with go1.26.11 Wed Nov 11 06:48:49 UTC 2026\nUse tags: with_gvisor\n")
	if !ok || v != [3]int{1, 19, 34} {
		t.Fatalf("%v %v", v, ok)
	}
	if _, ok := ParseVersion("Mihomo Meta alpha-c60750d linux amd64 with go1.26.11"); ok {
		t.Fatal("alpha build has no version")
	}
	min, _ := ParseVersion("v" + MinMihomo)
	for s, less := range map[string]bool{"v1.18.10": true, "v1.19.0": false, "v1.19.34": false, "v2.0.0": false, "v0.99.99": true} {
		v, _ := ParseVersion(s)
		if versionLess(v, min) != less {
			t.Errorf("%s < %s = %v", s, MinMihomo, !less)
		}
	}
}

func fakeMihomo(t *testing.T, version string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mihomo")
	script := "#!/bin/sh\necho 'Mihomo Meta " + version + " linux amd64'\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckMihomoVersion(t *testing.T) {
	if err := CheckMihomo(fakeMihomo(t, "v1.18.5"), nil); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("old version: %v", err)
	}
	if err := CheckMihomo(fakeMihomo(t, "v1.19.34"), nil); err != nil {
		t.Fatalf("new version: %v", err)
	}
	if err := CheckMihomo("/bin/true", nil); err == nil {
		t.Fatal("not mihomo")
	}
	if err := CheckMihomo("", nil); err == nil {
		t.Fatal("missing binary")
	}
}

func TestCheckMihomoConfig(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	if bin == "" {
		t.Skip("MIHOMO_BIN not set")
	}
	if err := CheckMihomo(bin, []byte("mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n")); err != nil {
		t.Fatal(err)
	}
	err := CheckMihomo(bin, []byte("rules:\n  - MATCH,NO-SUCH-POLICY\n"))
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("bad config accepted: %v", err)
	}
}
