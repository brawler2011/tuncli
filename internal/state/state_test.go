package state

import (
	"os"
	"path/filepath"
	"testing"
)

func store(t *testing.T) Store {
	t.Helper()
	return Store{Paths: Paths{Etc: t.TempDir()}}
}

func TestSettingsRoundTrip(t *testing.T) {
	s := store(t)
	st, err := s.Settings()
	if err != nil || st.Mode != Tun || st.Default != VPN || len(st.Presets) != 0 {
		t.Fatalf("defaults: %+v %v", st, err)
	}
	st.Mode, st.Default = Proxy, Direct
	st.Presets["ru"] = Direct
	if err := s.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	got, err := s.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != Proxy || got.Default != Direct || got.Presets["ru"] != Direct || len(got.Presets) != 1 {
		t.Fatalf("round trip: %+v", got)
	}
	fi, err := os.Stat(filepath.Join(s.Paths.Etc, "settings"))
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("settings perms: %v %v", fi.Mode(), err)
	}
}

func TestSettingsRejectsGarbage(t *testing.T) {
	s := store(t)
	if err := s.Write("settings", []byte("MODE=wireguard\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Settings(); err == nil {
		t.Fatal("want error for invalid MODE")
	}
	// Unknown keys and presets are ignored, not fatal.
	if err := s.Write("settings", []byte("# c\nFOO=1\nPRESET_XX=vpn\nDEFAULT=direct\n")); err != nil {
		t.Fatal(err)
	}
	if st, err := s.Settings(); err != nil || st.Default != Direct {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestSubscriptionValidation(t *testing.T) {
	s := store(t)
	for _, bad := range []string{"ftp://x", "drive.example.com/sub", "https://", "https://a b"} {
		if err := s.SetSubscription(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	const u = "https://drive.example.com/sub?token=abc&x=\"y\""
	if err := s.SetSubscription(u); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Subscription(); got != u {
		t.Fatalf("got %q", got)
	}
}

func TestHWID(t *testing.T) {
	s := store(t)
	if h, err := s.HWID(); h != "" || err != nil {
		t.Fatalf("missing hwid: %q %v", h, err)
	}
	_ = s.Write("hwid", []byte("abc-123\n"))
	if h, err := s.HWID(); h != "abc-123" || err != nil {
		t.Fatalf("%q %v", h, err)
	}
	_ = s.Write("hwid", []byte("a\"b\n"))
	if _, err := s.HWID(); err == nil {
		t.Fatal("want error for quote in hwid")
	}
}

func TestNormalizeDomain(t *testing.T) {
	ok := map[string]string{
		"Example.COM.": "example.com",
		"пример.рф":    "xn--e1afmkfd.xn--p1ai",
		"a-b.c":        "a-b.c",
	}
	for in, want := range ok {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "1.2.3.4", "*.example.com", "+.example.com", "-a.com", "a..b", "a_b.com", "a,b.com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRulesFile(t *testing.T) {
	s := store(t)
	rules := AddRule(nil, Rule{Domain: "example.com", Suffix: true, Outbound: Direct})
	rules = AddRule(rules, Rule{Domain: "api.example.com", Outbound: VPN})
	rules = AddRule(rules, Rule{Domain: "example.com", Suffix: true, Outbound: VPN}) // replaces
	if len(rules) != 2 {
		t.Fatalf("upsert: %+v", rules)
	}
	if err := s.SaveRules(rules); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(s.Paths.Etc, "rules"))
	if string(b) != "vpn api.example.com\nvpn +.example.com\n" {
		t.Fatalf("file: %q", b)
	}
	got, err := s.Rules()
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	rest, ok := RemoveRule(got, "+.example.com")
	if !ok || len(rest) != 1 || rest[0].Domain != "api.example.com" {
		t.Fatalf("remove: %+v %v", rest, ok)
	}
	if _, ok := RemoveRule(rest, "nope.com"); ok {
		t.Fatal("removed missing rule")
	}
	_ = s.Write("rules", []byte("tunnel example.com\n"))
	if _, err := s.Rules(); err == nil {
		t.Fatal("want error for bad outbound")
	}
}

func TestSnapshotRestore(t *testing.T) {
	s := store(t)
	_ = s.SaveSettings(DefaultSettings())
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	st := DefaultSettings()
	st.Default = Direct
	_ = s.SaveSettings(st)
	_ = s.SaveRules([]Rule{{Domain: "a.com", Outbound: VPN}})
	if err := s.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Settings(); got.Default != VPN {
		t.Fatalf("settings not restored: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(s.Paths.Etc, "rules")); !os.IsNotExist(err) {
		t.Fatalf("rules created by the change must be removed: %v", err)
	}
}

func TestSortRules(t *testing.T) {
	in := []Rule{
		{Domain: "b.com", Suffix: true},
		{Domain: "a.b.com", Suffix: true},
		{Domain: "b.com"},
		{Domain: "x.a.b.com"},
	}
	var got []string
	for _, r := range SortRules(in) {
		got = append(got, r.Key())
	}
	want := []string{"x.a.b.com", "b.com", "+.a.b.com", "+.b.com"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
