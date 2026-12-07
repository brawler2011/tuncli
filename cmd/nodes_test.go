package cmd

import "testing"

func TestResolveNode(t *testing.T) {
	nodes := []node{{Name: "AUTO"}, {Name: "🇩🇪 Hysteria2"}, {Name: "🇩🇪 VLESS"}, {Name: "🇩🇪 Hysteria2 (резерв)"}}
	cases := map[string]string{
		"1":            "AUTO",
		"3":            "🇩🇪 VLESS",
		"vless":        "🇩🇪 VLESS",
		"🇩🇪 Hysteria2": "🇩🇪 Hysteria2", // exact beats substring
		"резерв":       "🇩🇪 Hysteria2 (резерв)",
		"auto":         "AUTO",
	}
	for q, want := range cases {
		if got, err := resolveNode(nodes, q); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", q, got, err, want)
		}
	}
	for _, q := range []string{"0", "5", "hysteria", "nope"} {
		if got, err := resolveNode(nodes, q); err == nil {
			t.Errorf("%q: want error, got %q", q, got)
		}
	}
}
