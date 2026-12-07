package state

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"

	"golang.org/x/net/idna"
)

// Rule routes one domain (or a domain and all its subdomains) to an outbound.
type Rule struct {
	Domain   string
	Suffix   bool
	Outbound Outbound
}

func (r Rule) Key() string {
	if r.Suffix {
		return "+." + r.Domain
	}
	return r.Domain
}

// NormalizeDomain lowercases, strips a trailing dot and converts IDN to
// punycode, rejecting anything that is not a plain hostname.
func NormalizeDomain(s string) (string, error) {
	orig := s
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if strings.HasPrefix(s, "*.") || strings.HasPrefix(s, "+.") {
		return "", fmt.Errorf("invalid domain %q: use --suffix to include subdomains", orig)
	}
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", orig, err)
	}
	if a == "" || len(a) > 253 || net.ParseIP(a) != nil {
		return "", fmt.Errorf("invalid domain %q", orig)
	}
	for label := range strings.SplitSeq(a, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", orig)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("invalid domain %q", orig)
			}
		}
	}
	return a, nil
}

func (s Store) Rules() ([]Rule, error) {
	b, err := s.read("rules")
	if err != nil {
		return nil, err
	}
	var rules []Rule
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		bad := fmt.Errorf("%s:%d: want \"<vpn|direct> <domain|+.domain>\"", s.path("rules"), n)
		if len(f) != 2 {
			return nil, bad
		}
		o, err := ParseOutbound(f[0])
		if err != nil {
			return nil, bad
		}
		d, suffix := strings.CutPrefix(f[1], "+.")
		if d, err = NormalizeDomain(d); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", s.path("rules"), n, err)
		}
		rules = upsert(rules, Rule{Domain: d, Suffix: suffix, Outbound: o})
	}
	return rules, sc.Err()
}

func (s Store) SaveRules(rules []Rule) error {
	var b strings.Builder
	for _, r := range SortRules(rules) {
		fmt.Fprintf(&b, "%s %s\n", r.Outbound, r.Key())
	}
	return s.Write("rules", []byte(b.String()))
}

// AddRule adds or replaces the rule for the same domain and suffix flag.
func AddRule(rules []Rule, r Rule) []Rule { return upsert(rules, r) }

// RemoveRule removes the rule with the given key; ok is false if none matched.
func RemoveRule(rules []Rule, key string) (out []Rule, ok bool) {
	for _, r := range rules {
		if r.Key() == key {
			ok = true
			continue
		}
		out = append(out, r)
	}
	return out, ok
}

func upsert(rules []Rule, r Rule) []Rule {
	for i := range rules {
		if rules[i].Key() == r.Key() {
			rules[i] = r
			return rules
		}
	}
	return append(rules, r)
}

// SortRules orders rules most specific first: exact domains before suffixes,
// longer domains before shorter ones, so a rule for api.example.com wins over
// one for all of example.com.
func SortRules(rules []Rule) []Rule {
	out := append([]Rule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Suffix != b.Suffix {
			return !a.Suffix
		}
		if len(a.Domain) != len(b.Domain) {
			return len(a.Domain) > len(b.Domain)
		}
		return a.Domain < b.Domain
	})
	return out
}
