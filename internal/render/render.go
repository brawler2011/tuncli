// Package render generates the mihomo config from the VPN state.
package render

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/brawler2011/tuncli/internal/state"
)

const (
	// Mark carried by every socket mihomo opens. The kill switch only lets
	// marked traffic and the TUN out, so nothing else can bypass the VPN.
	Mark      = 354
	TunDevice = "tuncli0"
	ProxyPort = 2080
	// Transparent (redir) listener for sockets bound to the physical uplink
	// that try to reach a fake-ip address. tuncli-guard.nft DNATs them here.
	RedirPort = 2081
	// Must match the fake-ip range hardcoded in tuncli-guard.nft.
	FakeIPRange = "198.18.0.1/16"
	ProbeURL    = "https://www.gstatic.com/generate_204"
	// Group names used by the CLI.
	GroupSelect   = "PROXY"
	GroupAuto     = "AUTO"
	ProviderName  = "sub"
	presetBaseURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/meta/geo/geosite/"
)

type Input struct {
	Settings     state.Settings
	Subscription string
	HWID         string
	Rules        []state.Rule
	Socket       string
}

type config struct {
	MixedPort      int                      `yaml:"mixed-port"`
	BindAddress    string                   `yaml:"bind-address"`
	AllowLAN       bool                     `yaml:"allow-lan"`
	Mode           string                   `yaml:"mode"`
	LogLevel       string                   `yaml:"log-level"`
	IPv6           bool                     `yaml:"ipv6"`
	UnifiedDelay   bool                     `yaml:"unified-delay"`
	RoutingMark    int                      `yaml:"routing-mark"`
	ControllerSock string                   `yaml:"external-controller-unix"`
	Profile        profile                  `yaml:"profile"`
	Providers      map[string]proxyProvider `yaml:"proxy-providers"`
	Groups         []group                  `yaml:"proxy-groups"`
	Listeners      []listener               `yaml:"listeners,omitempty"`
	Tun            tun                      `yaml:"tun"`
	DNS            dns                      `yaml:"dns"`
	RuleProviders  map[string]ruleProvider  `yaml:"rule-providers,omitempty"`
	Rules          []string                 `yaml:"rules"`
}

type profile struct {
	StoreSelected bool `yaml:"store-selected"`
	StoreFakeIP   bool `yaml:"store-fake-ip"`
}

type proxyProvider struct {
	Type        string              `yaml:"type"`
	URL         string              `yaml:"url"`
	Path        string              `yaml:"path"`
	Interval    int                 `yaml:"interval"`
	Proxy       string              `yaml:"proxy"`
	Header      map[string][]string `yaml:"header"`
	HealthCheck healthCheck         `yaml:"health-check"`
}

type healthCheck struct {
	Enable   bool   `yaml:"enable"`
	URL      string `yaml:"url"`
	Interval int    `yaml:"interval"`
	Lazy     bool   `yaml:"lazy"`
}

type group struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"`
	Proxies   []string `yaml:"proxies,omitempty"`
	Use       []string `yaml:"use"`
	URL       string   `yaml:"url,omitempty"`
	Interval  int      `yaml:"interval,omitempty"`
	Tolerance int      `yaml:"tolerance,omitempty"`
}

type listener struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Port   int    `yaml:"port"`
	Listen string `yaml:"listen"`
}

type tun struct {
	Enable              bool     `yaml:"enable"`
	Device              string   `yaml:"device,omitempty"`
	Stack               string   `yaml:"stack,omitempty"`
	AutoRoute           bool     `yaml:"auto-route,omitempty"`
	AutoDetectInterface bool     `yaml:"auto-detect-interface,omitempty"`
	StrictRoute         bool     `yaml:"strict-route,omitempty"`
	DNSHijack           []string `yaml:"dns-hijack,omitempty"`
}

type dns struct {
	Enable                bool     `yaml:"enable"`
	IPv6                  bool     `yaml:"ipv6"`
	EnhancedMode          string   `yaml:"enhanced-mode"`
	FakeIPRange           string   `yaml:"fake-ip-range"`
	FakeIPFilter          []string `yaml:"fake-ip-filter"`
	RespectRules          bool     `yaml:"respect-rules"`
	Nameserver            []string `yaml:"nameserver"`
	ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
	DirectNameserver      []string `yaml:"direct-nameserver"`
}

type ruleProvider struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Interval int    `yaml:"interval"`
}

// Target maps a CLI outbound to a mihomo policy name.
func Target(o state.Outbound) string {
	if o == state.VPN {
		return GroupSelect
	}
	return "DIRECT"
}

// Local destinations always go direct: LAN, Docker, Tailscale, link-local.
var localRules = []string{
	"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
	"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
	"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
	"IP-CIDR6,::1/128,DIRECT,no-resolve",
	"IP-CIDR6,fc00::/7,DIRECT,no-resolve",
	"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
}

// Config renders the mihomo config for the given state.
func Config(in Input) ([]byte, error) {
	if in.Subscription == "" {
		return nil, fmt.Errorf("no subscription: run 'tuncli update <url>'")
	}
	if err := state.ValidateURL(in.Subscription); err != nil {
		return nil, err
	}
	st := in.Settings
	header := map[string][]string{"User-Agent": {"mihomo"}}
	if in.HWID != "" {
		header["x-hwid"] = []string{in.HWID}
	}
	c := config{
		MixedPort:      ProxyPort,
		BindAddress:    "127.0.0.1",
		Mode:           "rule",
		LogLevel:       "warning",
		IPv6:           true,
		UnifiedDelay:   true,
		RoutingMark:    Mark,
		ControllerSock: in.Socket,
		Profile:        profile{StoreSelected: true, StoreFakeIP: true},
		Providers: map[string]proxyProvider{ProviderName: {
			Type:        "http",
			URL:         in.Subscription,
			Path:        "./providers/sub.txt",
			Interval:    6 * 3600,
			Proxy:       "DIRECT",
			Header:      header,
			HealthCheck: healthCheck{Enable: true, URL: ProbeURL, Interval: 300},
		}},
		Groups: []group{
			{Name: GroupSelect, Type: "select", Proxies: []string{GroupAuto}, Use: []string{ProviderName}},
			{Name: GroupAuto, Type: "url-test", Use: []string{ProviderName}, URL: ProbeURL, Interval: 300, Tolerance: 50},
		},
		DNS: dns{
			Enable:       true,
			IPv6:         true,
			EnhancedMode: "fake-ip",
			FakeIPRange:  FakeIPRange,
			FakeIPFilter: []string{"+.lan", "+.local", "+.localdomain", "+.home.arpa", "+.internal", "localhost",
				"+.ntp.org", "time.*.com", "+.msftconnecttest.com", "+.msftncsi.com"},
			// DNS queries follow the rules, so they go through the VPN
			// whenever the default route does.
			RespectRules: true,
			Nameserver:   []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
			// Resolves VPN server hostnames before the tunnel exists.
			ProxyServerNameserver: []string{"https://1.1.1.1/dns-query", "77.88.8.8", "1.1.1.1"},
			// Resolves domains routed DIRECT. Not "system": systemd-resolved's
			// upstream queries are hijacked back into mihomo.
			DirectNameserver: []string{"77.88.8.8", "1.1.1.1"},
		},
	}
	if st.Mode == state.Tun {
		c.Tun = tun{
			Enable: true,
			Device: TunDevice,
			// gvisor handles TCP in userspace. The system stack hands TUN
			// connections to a local listener as inbound traffic on the TUN,
			// which host firewalls with an input DROP policy (ufw on Omarchy)
			// drop, leaving only UDP (DNS, QUIC) working.
			Stack:               "gvisor",
			AutoRoute:           true,
			AutoDetectInterface: true,
			StrictRoute:         true,
			DNSHijack:           []string{"any:53", "tcp://any:53"},
		}
		// A socket bound to the uplink (SO_BINDTODEVICE, e.g. NetworkManager's
		// connectivity check) bypasses the TUN routes, so a fake-ip address it
		// got from DNS leads nowhere and the kill switch drops it. The guard
		// DNATs such connections to the uplink's own address on this port, and
		// mihomo maps the fake IP back to the domain and routes it by the rules.
		// It has to listen on all addresses because the uplink's address
		// changes; the guard drops this port for anything not from the host.
		c.Listeners = []listener{{Name: "uplink-redir", Type: "redir", Port: RedirPort, Listen: "0.0.0.0"}}
	}

	c.Rules = append(c.Rules, localRules...)
	for _, r := range state.SortRules(in.Rules) {
		kind := "DOMAIN"
		if r.Suffix {
			kind = "DOMAIN-SUFFIX"
		}
		c.Rules = append(c.Rules, fmt.Sprintf("%s,%s,%s", kind, r.Domain, Target(r.Outbound)))
	}
	// VPN presets before direct ones, so an AI domain that is also in the
	// RU list still goes through the VPN.
	for _, o := range []state.Outbound{state.VPN, state.Direct} {
		for _, p := range state.Presets {
			if st.Presets[p.ID] != o {
				continue
			}
			if c.RuleProviders == nil {
				c.RuleProviders = map[string]ruleProvider{}
			}
			name := "preset-" + p.ID
			c.RuleProviders[name] = ruleProvider{
				Type: "http", Behavior: "domain", Format: "mrs",
				URL: presetBaseURL + p.File + ".mrs", Path: "./rules/" + name + ".mrs", Interval: 86400,
			}
			c.Rules = append(c.Rules, fmt.Sprintf("RULE-SET,%s,%s", name, Target(o)))
		}
	}
	c.Rules = append(c.Rules, "MATCH,"+Target(st.Default))

	var buf bytes.Buffer
	buf.WriteString("# Generated by 'tuncli' from the files next to it. Do not edit: it is overwritten.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
