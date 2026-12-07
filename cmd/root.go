// Package cmd implements the tuncli command line.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/brawler2011/tuncli/internal/mihomo"
	"github.com/brawler2011/tuncli/internal/render"
	"github.com/brawler2011/tuncli/internal/state"
	"github.com/brawler2011/tuncli/internal/system"
)

type app struct {
	paths state.Paths
	store state.Store
	api   *mihomo.Client
	out   io.Writer
}

func newApp() *app {
	p := state.PathsFromEnv()
	return &app{paths: p, store: state.Store{Paths: p}, api: mihomo.New(p.Sock), out: os.Stdout}
}

func (a *app) printf(format string, args ...any) { fmt.Fprintf(a.out, format, args...) }

// config renders the mihomo config from the current state.
func (a *app) config() ([]byte, error) {
	st, err := a.store.Settings()
	if err != nil {
		return nil, err
	}
	sub, err := a.store.Subscription()
	if err != nil {
		return nil, err
	}
	hwid, err := a.store.HWID()
	if err != nil {
		return nil, err
	}
	rules, err := a.store.Rules()
	if err != nil {
		return nil, err
	}
	return render.Config(render.Input{Settings: st, Subscription: sub, HWID: hwid, Rules: rules, Socket: a.paths.Sock})
}

// checkedConfig renders the config and has mihomo validate it, so a bad
// state or a too-old mihomo is reported here instead of as a dead service.
// The check is skipped only when no mihomo binary can be found at all.
func (a *app) checkedConfig() ([]byte, error) {
	cfg, err := a.config()
	if err != nil {
		return nil, err
	}
	if bin := system.FindMihomo(); bin != "" {
		if err := system.CheckMihomo(bin, cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// apply validates and writes config.yaml, then hot-reloads a running mihomo.
// An invalid config is never written, so the next start still works.
func (a *app) apply(ctx context.Context) error {
	cfg, err := a.checkedConfig()
	if err != nil {
		return err
	}
	if err := a.store.Write("config.yaml", cfg); err != nil {
		return err
	}
	if !a.api.Running(ctx) {
		return nil
	}
	return a.api.ApplyConfig(ctx, cfg)
}

// change saves new state and applies it. If the new config is rejected, the
// state files are rolled back, so the saved state always matches what runs.
func (a *app) change(ctx context.Context, save func() error) error {
	snap, err := a.store.Snapshot()
	if err != nil {
		return err
	}
	if err := save(); err != nil {
		return errors.Join(err, a.store.Restore(snap))
	}
	if err := a.apply(ctx); err != nil {
		return errors.Join(err, a.store.Restore(snap))
	}
	return nil
}

// guard applies the kill switch for the current mode, as root.
func (a *app) guard() error {
	if system.IsRoot() {
		st, err := a.store.Settings()
		if err != nil {
			return err
		}
		if st.Mode == state.Tun {
			return system.GuardUp()
		}
		return system.GuardDown()
	}
	return system.RunRoot(system.Self(), "guard", "up")
}

func (a *app) waitRunning(ctx context.Context, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if a.api.Running(ctx) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("mihomo did not come up within %s: see 'tuncli logs'", d)
}

func Execute(version string) error {
	a := newApp()
	root := &cobra.Command{
		Use:           "tuncli",
		Short:         "VPN on top of mihomo: subscription, nodes, routing, kill switch",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddGroup(
		&cobra.Group{ID: "conn", Title: "Connection:"},
		&cobra.Group{ID: "nodes", Title: "Subscription and nodes:"},
		&cobra.Group{ID: "routing", Title: "Routing:"},
		&cobra.Group{ID: "admin", Title: "Administration:"},
	)
	for _, c := range []*cobra.Command{
		a.startCmd(), a.stopCmd(), a.restartCmd(), a.statusCmd(), a.logsCmd(),
	} {
		c.GroupID = "conn"
		root.AddCommand(c)
	}
	for _, c := range []*cobra.Command{a.updateCmd(), a.listCmd(), a.pingCmd(), a.selectCmd()} {
		c.GroupID = "nodes"
		root.AddCommand(c)
	}
	for _, c := range []*cobra.Command{a.modeCmd(), a.defaultCmd(), a.ruleCmd(), a.presetCmd()} {
		c.GroupID = "routing"
		root.AddCommand(c)
	}
	for _, c := range []*cobra.Command{a.serviceCmd(), a.renderCmd(), a.guardCmd(), a.socketPermsCmd()} {
		c.GroupID = "admin"
		root.AddCommand(c)
	}
	root.SetCompletionCommandGroupID("admin")
	root.SetHelpCommandGroupID("admin")
	return root.ExecuteContext(context.Background())
}
