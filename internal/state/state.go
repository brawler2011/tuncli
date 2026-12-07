// Package state reads and writes the VPN state directory (/etc/tuncli).
//
// Files, all plain text so they can be inspected and edited by hand:
//
//	settings      KEY=value lines: MODE, DEFAULT, PRESET_RU, PRESET_AI
//	subscription  the subscription URL
//	hwid          optional, sent to the subscription server as x-hwid
//	rules         personal rules, "<vpn|direct> <domain|+.domain>" per line
//	config.yaml   the generated mihomo config
package state

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Paths locates the state; every field can be overridden from the
// environment so tests can run without touching the system.
type Paths struct {
	Etc     string // TUNCLI_ETC, state and generated config
	Home    string // TUNCLI_HOME, mihomo working directory (caches)
	Sock    string // TUNCLI_SOCK, mihomo API unix socket
	Systemd bool   // TUNCLI_SYSTEMD=0 disables systemctl/journalctl calls
}

func PathsFromEnv() Paths {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return Paths{
		Etc:     get("TUNCLI_ETC", "/etc/tuncli"),
		Home:    get("TUNCLI_HOME", "/var/lib/tuncli"),
		Sock:    get("TUNCLI_SOCK", "/run/tuncli/mihomo.sock"),
		Systemd: os.Getenv("TUNCLI_SYSTEMD") != "0",
	}
}

func (p Paths) Config() string { return filepath.Join(p.Etc, "config.yaml") }

type Mode string

const (
	Tun   Mode = "tun"
	Proxy Mode = "proxy"
)

type Outbound string

const (
	VPN    Outbound = "vpn"
	Direct Outbound = "direct"
	Off    Outbound = "off"
)

func ParseOutbound(s string) (Outbound, error) {
	switch o := Outbound(s); o {
	case VPN, Direct:
		return o, nil
	}
	return "", fmt.Errorf("invalid outbound %q: use vpn or direct", s)
}

// Preset is a community domain list that can be routed as a whole.
type Preset struct {
	ID          string
	File        string // file name in MetaCubeX/meta-rules-dat geo/geosite
	Recommended Outbound
}

var Presets = []Preset{
	{"ru", "category-ru", Direct},
	{"ai", "category-ai-!cn", VPN},
}

func FindPreset(id string) (Preset, error) {
	for _, p := range Presets {
		if p.ID == id {
			return p, nil
		}
	}
	return Preset{}, fmt.Errorf("unknown preset %q (available: ru, ai)", id)
}

type Settings struct {
	Mode    Mode
	Default Outbound
	Presets map[string]Outbound // preset ID -> VPN or Direct; absent = off
}

func DefaultSettings() Settings {
	return Settings{Mode: Tun, Default: VPN, Presets: map[string]Outbound{}}
}

// Store reads and writes the files in Paths.Etc.
type Store struct{ Paths Paths }

func (s Store) path(name string) string { return filepath.Join(s.Paths.Etc, name) }

func (s Store) read(name string) ([]byte, error) {
	b, err := os.ReadFile(s.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, permHint(err)
}

// Write atomically replaces a state file. Files stay group read/write and
// owned by the directory's group, so the owner can manage the VPN without
// sudo even when root wrote the file.
func (s Store) Write(name string, data []byte) error {
	if _, err := os.Stat(s.Paths.Etc); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s does not exist: install first with 'sudo tuncli service install'", s.Paths.Etc)
	}
	tmp, err := os.CreateTemp(s.Paths.Etc, ".tmp-"+name+"-*")
	if err != nil {
		return permHint(err)
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(0o660)
	}
	if err == nil && os.Geteuid() == 0 {
		var st os.FileInfo
		if st, err = os.Stat(s.Paths.Etc); err == nil {
			err = tmp.Chown(-1, int(st.Sys().(*syscall.Stat_t).Gid))
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path(name))
}

func permHint(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w (is the VPN installed and are you in the group that owns it? Log out and back in after install)", err)
	}
	return err
}

// Snapshot holds the user-editable state files, for rolling back a change.
type Snapshot map[string][]byte

var snapshotFiles = []string{"settings", "rules", "subscription"}

func (s Store) Snapshot() (Snapshot, error) {
	snap := Snapshot{}
	for _, name := range snapshotFiles {
		b, err := os.ReadFile(s.path(name))
		if errors.Is(err, fs.ErrNotExist) {
			snap[name] = nil
			continue
		}
		if err != nil {
			return nil, permHint(err)
		}
		snap[name] = b
	}
	return snap, nil
}

func (s Store) Restore(snap Snapshot) error {
	var errs []error
	for name, b := range snap {
		if b == nil {
			if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		errs = append(errs, s.Write(name, b))
	}
	return errors.Join(errs...)
}

func (s Store) Settings() (Settings, error) {
	st := DefaultSettings()
	b, err := s.read("settings")
	if err != nil {
		return st, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		bad := func() error { return fmt.Errorf("%s:%d: invalid %s=%s", s.path("settings"), n, k, v) }
		switch k {
		case "MODE":
			if v != string(Tun) && v != string(Proxy) {
				return st, bad()
			}
			st.Mode = Mode(v)
		case "DEFAULT":
			o, err := ParseOutbound(v)
			if err != nil {
				return st, bad()
			}
			st.Default = o
		default:
			id, ok := strings.CutPrefix(k, "PRESET_")
			if !ok {
				continue // unknown keys are ignored for forward compatibility
			}
			id = strings.ToLower(id)
			if _, err := FindPreset(id); err != nil {
				continue
			}
			switch Outbound(v) {
			case Off, "":
				delete(st.Presets, id)
			case VPN, Direct:
				st.Presets[id] = Outbound(v)
			default:
				return st, bad()
			}
		}
	}
	return st, sc.Err()
}

func (s Store) SaveSettings(st Settings) error {
	var b strings.Builder
	fmt.Fprintf(&b, "MODE=%s\nDEFAULT=%s\n", st.Mode, st.Default)
	for _, p := range Presets {
		o, ok := st.Presets[p.ID]
		if !ok {
			o = Off
		}
		fmt.Fprintf(&b, "PRESET_%s=%s\n", strings.ToUpper(p.ID), o)
	}
	return s.Write("settings", []byte(b.String()))
}

// ValidateURL accepts http(s) subscription URLs.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("invalid subscription URL %q: need http:// or https://", raw)
	}
	return nil
}

func (s Store) Subscription() (string, error) {
	b, err := s.read("subscription")
	return strings.TrimSpace(firstLine(b)), err
}

func (s Store) SetSubscription(raw string) error {
	if err := ValidateURL(raw); err != nil {
		return err
	}
	return s.Write("subscription", []byte(raw+"\n"))
}

var hwidRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (s Store) HWID() (string, error) {
	b, err := s.read("hwid")
	h := strings.TrimSpace(firstLine(b))
	if err == nil && h != "" && !hwidRe.MatchString(h) {
		err = fmt.Errorf("invalid HWID in %s", s.path("hwid"))
	}
	return h, err
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(string(b), "\n")
	return line
}
