package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/brawler2011/tuncli/internal/state"
)

func input() Input {
	return Input{
		Settings:     state.DefaultSettings(),
		Subscription: "https://sub.example.com/s?token=a&b=\"c\"",
		Socket:       "/run/tuncli/mihomo.sock",
	}
}

func parse(t *testing.T, in Input) map[string]any {
	t.Helper()
	b, err := Config(in)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid yaml: %v\n%s", err, b)
	}
	return m
}

func rules(m map[string]any) []string {
	var out []string
	for _, r := range m["rules"].([]any) {
		out = append(out, r.(string))
	}
	return out
}

func TestDefaults(t *testing.T) {
	m := parse(t, input())
	if m["routing-mark"] != Mark || m["external-controller-unix"] != "/run/tuncli/mihomo.sock" || m["bind-address"] != "127.0.0.1" {
		t.Fatalf("general: %v", m)
	}
	tun := m["tun"].(map[string]any)
	if tun["enable"] != true || tun["device"] != TunDevice || tun["strict-route"] != true {
		t.Fatalf("tun: %v", tun)
	}
	ls := m["listeners"].([]any)
	if l := ls[0].(map[string]any); len(ls) != 1 || l["type"] != "redir" || l["port"] != RedirPort || l["listen"] != "0.0.0.0" {
		t.Fatalf("listeners: %v", ls)
	}
	if m["dns"].(map[string]any)["fake-ip-range"] != FakeIPRange {
		t.Fatalf("fake-ip-range: %v", m["dns"])
	}
	sub := m["proxy-providers"].(map[string]any)["sub"].(map[string]any)
	if sub["url"] != input().Subscription {
		t.Fatalf("url not preserved: %v", sub["url"])
	}
	if _, ok := sub["header"].(map[string]any)["x-hwid"]; ok {
		t.Fatal("x-hwid without hwid")
	}
	r := rules(m)
	if r[len(r)-1] != "MATCH,PROXY" {
		t.Fatalf("last rule %q", r[len(r)-1])
	}
	if _, ok := m["rule-providers"]; ok {
		t.Fatal("rule-providers without presets")
	}
}

func TestProxyModeAndDirectDefault(t *testing.T) {
	in := input()
	in.Settings.Mode = state.Proxy
	in.Settings.Default = state.Direct
	m := parse(t, in)
	if tun := m["tun"].(map[string]any); tun["enable"] != false || len(tun) != 1 {
		t.Fatalf("tun in proxy mode: %v", tun)
	}
	if _, ok := m["listeners"]; ok {
		t.Fatal("redir listener in proxy mode (no guard to DNAT to it)")
	}
	if r := rules(m); r[len(r)-1] != "MATCH,DIRECT" {
		t.Fatalf("last rule %q", r[len(r)-1])
	}
}

func TestRulesOrder(t *testing.T) {
	in := input()
	in.HWID = "abc"
	in.Settings.Presets = map[string]state.Outbound{"ru": state.Direct, "ai": state.VPN}
	in.Rules = []state.Rule{
		{Domain: "example.com", Suffix: true, Outbound: state.Direct},
		{Domain: "api.example.com", Outbound: state.VPN},
	}
	m := parse(t, in)
	r := rules(m)
	tail := r[len(r)-5:]
	want := []string{
		"DOMAIN,api.example.com,PROXY",
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"RULE-SET,preset-ai,PROXY",
		"RULE-SET,preset-ru,DIRECT",
		"MATCH,PROXY",
	}
	if !slices.Equal(tail, want) {
		t.Fatalf("got %v\nwant %v", tail, want)
	}
	if !strings.HasPrefix(r[0], "IP-CIDR,127.0.0.0/8,DIRECT") {
		t.Fatalf("local rules must come first: %v", r[0])
	}
	rp := m["rule-providers"].(map[string]any)
	if _, ok := rp["preset-ru"]; !ok {
		t.Fatalf("rule providers: %v", rp)
	}
	h := m["proxy-providers"].(map[string]any)["sub"].(map[string]any)["header"].(map[string]any)
	if h["x-hwid"].([]any)[0] != "abc" {
		t.Fatalf("hwid header: %v", h)
	}
}

func TestNoSubscription(t *testing.T) {
	in := input()
	in.Subscription = ""
	if _, err := Config(in); err == nil {
		t.Fatal("want error")
	}
}

// With MIHOMO_BIN set, the generated config is checked by mihomo itself.
func TestMihomoAccepts(t *testing.T) {
	bin := os.Getenv("MIHOMO_BIN")
	if bin == "" {
		t.Skip("MIHOMO_BIN not set")
	}
	in := input()
	in.Settings.Presets = map[string]state.Outbound{"ru": state.Direct}
	in.Rules = []state.Rule{{Domain: "example.com", Suffix: true, Outbound: state.Direct}}
	for _, mode := range []state.Mode{state.Tun, state.Proxy} {
		in.Settings.Mode = mode
		b, err := Config(in)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		f := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "-t", "-d", dir, "-f", f).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "test is successful") {
			t.Fatalf("mihomo -t (%s): %v\n%s", mode, err, out)
		}
	}
}
