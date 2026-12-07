// Package system wraps systemd, nftables and installation.
package system

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

//go:embed assets/tuncli-guard.nft
var GuardRules string

//go:embed assets/tuncli-guard.service
var guardUnit string

//go:embed assets/tuncli.service
var vpnUnit string

const (
	Service      = "tuncli.service"
	GuardService = "tuncli-guard.service"
	GuardTable   = "tuncli_guard"
	BinPath      = "/usr/local/bin/tuncli"
	unitDir      = "/etc/systemd/system"
)

func IsRoot() bool { return os.Geteuid() == 0 }

// Command runs as root, through sudo when needed, with the terminal attached
// so sudo can ask for a password.
func Command(name string, args ...string) *exec.Cmd {
	if !IsRoot() {
		args = append([]string{name}, args...)
		name = "sudo"
	}
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c
}

// RunRoot runs a command as root and reports its failure with the command line.
func RunRoot(name string, args ...string) error {
	if err := Command(name, args...).Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// Self returns the path of the running binary, for re-running it as root.
func Self() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return BinPath
}

func Systemctl(args ...string) error { return RunRoot("systemctl", args...) }

// UnitActive asks systemd whether a unit is active (no root needed).
func UnitActive(unit string) string {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	if s := strings.TrimSpace(string(out)); s != "" {
		return s
	}
	return "unknown"
}

func UnitEnabled(unit string) bool {
	return exec.Command("systemctl", "is-enabled", "-q", unit).Run() == nil
}

// GuardUp atomically loads (or replaces) the kill switch table. Root only.
func GuardUp() error {
	if !IsRoot() {
		return errors.New("guard needs root")
	}
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(GuardRules)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, out)
	}
	return nil
}

// GuardDown removes the kill switch table if present. Root only.
func GuardDown() error {
	if !IsRoot() {
		return errors.New("guard needs root")
	}
	if !tableExists(GuardTable) {
		return nil
	}
	if out, err := exec.Command("nft", "delete", "table", "inet", GuardTable).CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, out)
	}
	return nil
}

func tableExists(name string) bool {
	return exec.Command("nft", "list", "table", "inet", name).Run() == nil
}
