package system

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MinMihomo is the oldest mihomo that understands every key in the generated
// config (direct-nameserver appeared in 1.18.10; mihomo silently ignores
// unknown keys, so 'mihomo -t' alone cannot catch a too-old binary).
const MinMihomo = "1.19.0"

var versionRe = regexp.MustCompile(`\bv(\d+)\.(\d+)\.(\d+)\b`)

// ParseVersion extracts the version from 'mihomo -v' output. ok is false for
// builds without a release number (alpha builds print a commit hash).
func ParseVersion(out string) (v [3]int, ok bool) {
	line, _, _ := strings.Cut(out, "\n")
	m := versionRe.FindStringSubmatch(line)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func versionLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// FindMihomo returns the mihomo binary the service uses: $TUNCLI_MIHOMO, the
// ExecStart of the installed unit, or a standard location. "" if none.
func FindMihomo() string {
	if p := os.Getenv("TUNCLI_MIHOMO"); p != "" {
		return p
	}
	if f, err := os.Open(filepath.Join(unitDir, Service)); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if rest, ok := strings.CutPrefix(sc.Text(), "ExecStart="); ok {
				if fields := strings.Fields(rest); len(fields) > 0 {
					return fields[0]
				}
			}
		}
	}
	for _, p := range []string{"/usr/bin/mihomo", "/usr/local/bin/mihomo"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("mihomo"); err == nil {
		return p
	}
	return ""
}

// CheckMihomo verifies that bin is a mihomo new enough for the generated
// config and, if cfg is given, that it accepts the config ('mihomo -t').
func CheckMihomo(bin string, cfg []byte) error {
	if bin == "" {
		return fmt.Errorf("mihomo not found: install it (yay -S mihomo-bin)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-v").Output()
	if err != nil || !strings.Contains(string(out), "Mihomo") {
		return fmt.Errorf("%s is not a working mihomo binary", bin)
	}
	minV, _ := ParseVersion("v" + MinMihomo)
	if v, ok := ParseVersion(string(out)); ok && versionLess(v, minV) {
		return fmt.Errorf("mihomo %d.%d.%d at %s is too old: need %s or newer (yay -S mihomo-bin)", v[0], v[1], v[2], bin, MinMihomo)
	}
	if cfg == nil {
		return nil
	}
	dir, err := os.MkdirTemp("", "tuncli-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(f, cfg, 0o600); err != nil {
		return err
	}
	res, err := exec.CommandContext(ctx, bin, "-t", "-d", dir, "-f", f).CombinedOutput()
	if err != nil || !strings.Contains(string(res), "test is successful") {
		lines := strings.Split(strings.TrimSpace(string(res)), "\n")
		if len(lines) > 5 {
			lines = lines[len(lines)-5:]
		}
		return fmt.Errorf("mihomo rejected the generated config:\n  %s", strings.Join(lines, "\n  "))
	}
	return nil
}
