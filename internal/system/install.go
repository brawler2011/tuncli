package system

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

type InstallOptions struct {
	Mihomo       string // path to the mihomo binary; looked up in PATH if empty
	Subscription string // optional subscription URL to save
	Etc          string
}

// Install copies this binary to /usr/local/bin, writes the systemd units and
// creates the state directory owned by the invoking (sudo) user's group.
// It does not start anything.
func Install(o InstallOptions) (string, error) {
	if !IsRoot() {
		return "", errors.New("run with sudo: sudo tuncli service install")
	}
	owner := os.Getenv("SUDO_USER")
	if owner == "" || owner == "root" {
		return "", errors.New("run through sudo from your own user, so the VPN can be managed without root")
	}
	u, err := user.Lookup(owner)
	if err != nil {
		return "", err
	}
	gid, _ := strconv.Atoi(u.Gid)
	grp, err := user.LookupGroupId(u.Gid)
	if err != nil {
		return "", err
	}

	mihomo := o.Mihomo
	if mihomo == "" {
		for _, p := range []string{"/usr/bin/mihomo", "/usr/local/bin/mihomo"} {
			if _, err := os.Stat(p); err == nil {
				mihomo = p
				break
			}
		}
	}
	if mihomo == "" {
		return "", errors.New("mihomo not found: install it (yay -S mihomo-bin) or pass --mihomo /path/to/mihomo")
	}
	if mihomo, err = filepath.Abs(mihomo); err != nil {
		return "", err
	}
	if err := CheckMihomo(mihomo, nil); err != nil {
		return "", err
	}
	for _, tool := range []string{"nft", "systemctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			return "", fmt.Errorf("%s is required", tool)
		}
	}
	if err := checkConflicts(); err != nil {
		return "", err
	}

	if err := installSelf(); err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(unitDir, GuardService), unit(guardUnit, mihomo), 0o644); err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(unitDir, Service), unit(vpnUnit, mihomo), 0o644); err != nil {
		return "", err
	}
	if err := os.MkdirAll(o.Etc, 0o770); err != nil {
		return "", err
	}
	if err := os.Chown(o.Etc, 0, gid); err != nil {
		return "", err
	}
	if err := os.Chmod(o.Etc, 0o2770); err != nil {
		return "", err
	}
	if err := Systemctl("daemon-reload"); err != nil {
		return "", err
	}
	return fmt.Sprintf("installed: %s, units in %s, state in %s (group %s), mihomo %s",
		BinPath, unitDir, o.Etc, grp.Name, mihomo), nil
}

func unit(tmpl, mihomo string) []byte {
	return []byte(strings.NewReplacer("@BIN@", BinPath, "@MIHOMO@", mihomo).Replace(tmpl))
}

// Two TUN clients or two kill switches would block each other.
func checkConflicts() error {
	var problems []string
	if UnitActive("happd.service") == "active" || UnitEnabled("happd.service") {
		problems = append(problems, "Happ is running: sudo systemctl disable --now happd")
	}
	if len(problems) > 0 {
		return fmt.Errorf("another VPN would conflict, remove it first:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

func installSelf() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self == BinPath {
		return nil
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	data, err := io.ReadAll(src)
	if err != nil {
		return err
	}
	return writeFile(BinPath, data, 0o755)
}

// writeFile writes atomically as root:root.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tuncli-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Uninstall stops everything, restores internet and removes installed files.
func Uninstall(etc string, purge bool) error {
	if !IsRoot() {
		return errors.New("run with sudo: sudo tuncli service uninstall")
	}
	_ = exec.Command("systemctl", "disable", "--now", Service, GuardService).Run()
	if err := GuardDown(); err != nil {
		return err
	}
	for _, p := range []string{filepath.Join(unitDir, Service), filepath.Join(unitDir, GuardService), BinPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.RemoveAll("/var/lib/tuncli"); err != nil {
		return err
	}
	if purge {
		if err := os.RemoveAll(etc); err != nil {
			return err
		}
	}
	return Systemctl("daemon-reload")
}
