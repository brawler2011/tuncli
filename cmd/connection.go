package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brawler2011/tuncli/internal/render"
	"github.com/brawler2011/tuncli/internal/state"
	"github.com/brawler2011/tuncli/internal/system"
)

var errNoSystemd = errors.New("this command needs the systemd service (TUNCLI_SYSTEMD=0 is set)")

func (a *app) startCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "start",
		Short: "Connect in the background and reconnect after reboot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !a.paths.Systemd {
				return errNoSystemd
			}
			if sub, err := a.store.Subscription(); err != nil {
				return err
			} else if sub == "" {
				return errors.New("no subscription: run 'tuncli update <url>' first")
			}
			cfg, err := a.config()
			if err != nil {
				return err
			}
			if err := system.CheckMihomo(system.FindMihomo(), cfg); err != nil {
				return err
			}
			if err := system.Systemctl("enable", "-q", system.GuardService, system.Service); err != nil {
				return err
			}
			if err := system.Systemctl("restart", system.GuardService); err != nil {
				return err
			}
			if err := system.Systemctl("start", system.Service); err != nil {
				return err
			}
			if err := a.waitRunning(cmd.Context(), 20*time.Second); err != nil {
				return err
			}
			return a.printStatus(cmd, false)
		},
	}
}

func (a *app) stopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Disconnect, restore internet and stay off after reboot",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if !a.paths.Systemd {
				return errNoSystemd
			}
			if err := system.Systemctl("disable", "-q", "--now", system.Service, system.GuardService); err != nil {
				return err
			}
			if system.IsRoot() {
				if err := system.GuardDown(); err != nil {
					return err
				}
			} else if err := system.RunRoot(system.Self(), "guard", "down"); err != nil {
				return err
			}
			a.printf("VPN stopped, internet restored. It stays off after reboot until 'tuncli start'.\n")
			return nil
		},
	}
}

func (a *app) restartCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restart",
		Short: "Reconnect",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !a.paths.Systemd {
				return errNoSystemd
			}
			if system.UnitActive(system.Service) != "active" {
				return errors.New("VPN is stopped: use 'tuncli start'")
			}
			if err := system.Systemctl("restart", system.Service); err != nil {
				return err
			}
			if err := a.waitRunning(cmd.Context(), 20*time.Second); err != nil {
				return err
			}
			return a.printStatus(cmd, false)
		},
	}
}

type statusJSON struct {
	Service    string            `json:"service"`
	KillSwitch string            `json:"kill_switch"`
	Mode       state.Mode        `json:"mode"`
	Running    bool              `json:"running"`
	Node       string            `json:"node,omitempty"`
	AutoNode   string            `json:"auto_node,omitempty"`
	DelayMS    int               `json:"delay_ms,omitempty"`
	Nodes      int               `json:"nodes,omitempty"`
	UpdatedAt  *time.Time        `json:"subscription_updated_at,omitempty"`
	Proxy      string            `json:"proxy,omitempty"`
	Default    state.Outbound    `json:"default"`
	Presets    map[string]string `json:"presets,omitempty"`
	Error      string            `json:"error,omitempty"`
}

func (a *app) statusCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Service, kill switch, node, subscription and routing",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.printStatus(cmd, asJSON)
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return c
}

func (a *app) printStatus(cmd *cobra.Command, asJSON bool) error {
	ctx := cmd.Context()
	st, err := a.store.Settings()
	if err != nil {
		return err
	}
	s := statusJSON{Service: "n/a", KillSwitch: "n/a", Mode: st.Mode, Default: st.Default}
	if a.paths.Systemd {
		s.Service = system.UnitActive(system.Service)
		s.KillSwitch = system.UnitActive(system.GuardService)
		if s.KillSwitch == "active" && st.Mode != state.Tun {
			s.KillSwitch = "off (proxy mode)"
		}
	}
	if len(st.Presets) > 0 {
		s.Presets = map[string]string{}
		for id, o := range st.Presets {
			s.Presets[id] = string(o)
		}
	}
	if s.Running = a.api.Running(ctx); s.Running {
		s.Proxy = fmt.Sprintf("127.0.0.1:%d", render.ProxyPort)
		if g, err := a.api.Proxy(ctx, render.GroupSelect); err != nil {
			s.Error = err.Error()
		} else {
			s.Node = g.Now
			if g.Now == render.GroupAuto {
				if auto, err := a.api.Proxy(ctx, render.GroupAuto); err == nil {
					s.AutoNode, s.DelayMS = auto.Now, auto.LastDelay()
				}
			} else if p, err := a.api.Proxy(ctx, g.Now); err == nil {
				s.DelayMS = p.LastDelay()
			}
		}
		if p, err := a.api.Provider(ctx, render.ProviderName); err == nil {
			s.Nodes = len(p.Proxies)
			if !p.UpdatedAt.IsZero() {
				t := p.UpdatedAt.Local()
				s.UpdatedAt = &t
			}
		}
	}
	if asJSON {
		e := json.NewEncoder(a.out)
		e.SetIndent("", "  ")
		return e.Encode(s)
	}
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(w, "%s\t%s\n", k, v) }
	row("service", s.Service)
	row("kill switch", s.KillSwitch)
	row("mode", string(s.Mode))
	if s.Running {
		node := s.Node
		if s.AutoNode != "" {
			node += " → " + s.AutoNode
		}
		if s.DelayMS > 0 {
			node += fmt.Sprintf(" (%d ms)", s.DelayMS)
		}
		row("node", node)
		sub := fmt.Sprintf("%d nodes", s.Nodes)
		if s.UpdatedAt != nil {
			sub += ", updated " + s.UpdatedAt.Format("2006-01-02 15:04")
		}
		row("subscription", sub)
		row("proxy", s.Proxy+" (HTTP+SOCKS5)")
	} else {
		row("mihomo", "not running")
	}
	row("default", string(s.Default))
	for _, p := range state.Presets {
		if o, ok := s.Presets[p.ID]; ok {
			row("preset "+p.ID, o)
		}
	}
	if s.Error != "" {
		row("error", s.Error)
	}
	return w.Flush()
}

func (a *app) logsCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "logs [journalctl flags]",
		Short:              "mihomo and kill switch logs (e.g. tuncli logs -f)",
		DisableFlagParsing: true,
		RunE: func(_ *cobra.Command, args []string) error {
			if !a.paths.Systemd {
				return errNoSystemd
			}
			path, err := exec.LookPath("journalctl")
			if err != nil {
				return err
			}
			argv := append([]string{"journalctl", "-u", system.Service, "-u", system.GuardService, "--no-hostname"}, args...)
			return syscall.Exec(path, argv, os.Environ())
		},
	}
}

func (a *app) serviceCmd() *cobra.Command {
	c := &cobra.Command{Use: "service", Short: "Install or remove the system service (root)"}
	var opts system.InstallOptions
	install := &cobra.Command{
		Use:   "install",
		Short: "Install binary, kill switch and systemd units (does not start)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			opts.Etc = a.paths.Etc
			if opts.Subscription != "" {
				if err := state.ValidateURL(opts.Subscription); err != nil {
					return err
				}
			}
			msg, err := system.Install(opts)
			if err != nil {
				return err
			}
			if _, err := os.Stat(a.paths.Etc + "/settings"); err != nil {
				if err := a.store.SaveSettings(state.DefaultSettings()); err != nil {
					return err
				}
			}
			if opts.Subscription != "" {
				if err := a.store.SetSubscription(opts.Subscription); err != nil {
					return err
				}
			}
			if sub, _ := a.store.Subscription(); sub != "" {
				if _, err := a.checkedConfig(); err != nil {
					return err
				}
			}
			a.printf("%s\n", msg)
			if sub, _ := a.store.Subscription(); sub == "" {
				a.printf("next: tuncli update <subscription-url>\n")
			}
			a.printf("then: tuncli start\n")
			return nil
		},
	}
	install.Flags().StringVar(&opts.Mihomo, "mihomo", "", "path to the mihomo binary (default: /usr/bin/mihomo or /usr/local/bin/mihomo)")
	install.Flags().StringVar(&opts.Subscription, "sub", "", "subscription URL to save")
	var purge bool
	uninstall := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop the VPN, restore internet and remove the service",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := system.Uninstall(a.paths.Etc, purge); err != nil {
				return err
			}
			if purge {
				a.printf("uninstalled, state removed\n")
			} else {
				a.printf("uninstalled, state kept in %s (use --purge to remove)\n", a.paths.Etc)
			}
			return nil
		},
	}
	uninstall.Flags().BoolVar(&purge, "purge", false, "also remove "+a.paths.Etc)
	c.AddCommand(install, uninstall)
	return c
}

func (a *app) renderCmd() *cobra.Command {
	var writeFile bool
	c := &cobra.Command{
		Use:   "render",
		Short: "Print the generated mihomo config (--write saves it)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if writeFile {
				cfg, err := a.checkedConfig()
				if err != nil {
					return err
				}
				return a.store.Write("config.yaml", cfg)
			}
			cfg, err := a.config()
			if err != nil {
				return err
			}
			_, err = a.out.Write(cfg)
			return err
		},
	}
	c.Flags().BoolVar(&writeFile, "write", false, "write "+a.paths.Config())
	return c
}

func (a *app) guardCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "guard up|down",
		Short:     "Load or remove the kill switch (root; used by tuncli-guard.service)",
		Hidden:    true,
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		ValidArgs: []string{"up", "down"},
		RunE: func(_ *cobra.Command, args []string) error {
			if !system.IsRoot() {
				return errors.New("guard needs root")
			}
			if args[0] == "down" {
				return system.GuardDown()
			}
			return a.guard()
		},
	}
}

// socket-perms runs after mihomo starts (ExecStartPost) and lets the group that
// owns the state directory use the API socket, so 'tuncli select' needs no sudo.
func (a *app) socketPermsCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "socket-perms",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			deadline := time.Now().Add(15 * time.Second)
			for {
				if fi, err := os.Stat(a.paths.Sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
					break
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("mihomo did not create %s", a.paths.Sock)
				}
				time.Sleep(100 * time.Millisecond)
			}
			etc, err := os.Stat(a.paths.Etc)
			if err != nil {
				return err
			}
			if err := os.Chown(a.paths.Sock, 0, int(etc.Sys().(*syscall.Stat_t).Gid)); err != nil {
				return err
			}
			return os.Chmod(a.paths.Sock, 0o660)
		},
	}
}
