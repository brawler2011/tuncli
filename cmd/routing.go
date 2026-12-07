package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/brawler2011/tuncli/internal/state"
)

func (a *app) modeCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "mode tun|proxy",
		Short:     "tun: whole system with kill switch; proxy: only 127.0.0.1:2080",
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		ValidArgs: []string{"tun", "proxy"},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := a.store.Settings()
			if err != nil {
				return err
			}
			st.Mode = state.Mode(args[0])
			running := a.api.Running(ctx)
			snap, err := a.store.Snapshot()
			if err != nil {
				return err
			}
			if err := a.store.SaveSettings(st); err != nil {
				return err
			}
			// Never leave a window without protection: to tun, guard first;
			// to proxy, drop the TUN first.
			if running && st.Mode == state.Tun {
				if err := a.guard(); err != nil {
					return errors.Join(err, a.store.Restore(snap))
				}
			}
			if err := a.apply(ctx); err != nil {
				err = errors.Join(err, a.store.Restore(snap))
				if running {
					err = errors.Join(err, a.guard()) // back to the old mode's guard
				}
				return err
			}
			if running && st.Mode == state.Proxy {
				if err := a.guard(); err != nil {
					return err
				}
			}
			a.printf("mode: %s\n", st.Mode)
			return nil
		},
	}
}

func (a *app) defaultCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "default vpn|direct",
		Short:     "Where traffic goes when no rule matches",
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		ValidArgs: []string{"vpn", "direct"},
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.store.Settings()
			if err != nil {
				return err
			}
			st.Default = state.Outbound(args[0])
			if err := a.change(cmd.Context(), func() error { return a.store.SaveSettings(st) }); err != nil {
				return err
			}
			a.printf("default: %s\n", st.Default)
			return nil
		},
	}
}

func (a *app) ruleCmd() *cobra.Command {
	c := &cobra.Command{Use: "rule", Short: "Personal domain rules (applied immediately)"}
	list := &cobra.Command{
		Use:   "list",
		Short: "Show personal rules, most specific first",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			rules, err := a.store.Rules()
			if err != nil {
				return err
			}
			if len(rules) == 0 {
				a.printf("no personal rules\n")
			}
			for _, r := range state.SortRules(rules) {
				a.printf("%-6s %s\n", r.Outbound, r.Key())
			}
			return nil
		},
	}
	var suffix bool
	add := &cobra.Command{
		Use:   "add <domain> vpn|direct",
		Short: "Route a domain (with --suffix: and its subdomains)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := state.NormalizeDomain(args[0])
			if err != nil {
				return err
			}
			o, err := state.ParseOutbound(args[1])
			if err != nil {
				return err
			}
			rules, err := a.store.Rules()
			if err != nil {
				return err
			}
			r := state.Rule{Domain: d, Suffix: suffix, Outbound: o}
			if err := a.change(cmd.Context(), func() error { return a.store.SaveRules(state.AddRule(rules, r)) }); err != nil {
				return err
			}
			a.printf("rule: %s → %s\n", r.Key(), o)
			return nil
		},
	}
	add.Flags().BoolVar(&suffix, "suffix", false, "also match all subdomains")
	var rmSuffix bool
	remove := &cobra.Command{
		Use:     "remove <domain>",
		Aliases: []string{"rm"},
		Short:   "Remove a personal rule",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := state.NormalizeDomain(args[0])
			if err != nil {
				return err
			}
			rules, err := a.store.Rules()
			if err != nil {
				return err
			}
			key := state.Rule{Domain: d, Suffix: rmSuffix}.Key()
			rest, ok := state.RemoveRule(rules, key)
			if !ok {
				return fmt.Errorf("no rule for %s (see 'tuncli rule list')", key)
			}
			if err := a.change(cmd.Context(), func() error { return a.store.SaveRules(rest) }); err != nil {
				return err
			}
			a.printf("removed: %s\n", key)
			return nil
		},
	}
	remove.Flags().BoolVar(&rmSuffix, "suffix", false, "remove the subdomain rule")
	c.AddCommand(list, add, remove)
	return c
}

func (a *app) presetCmd() *cobra.Command {
	c := &cobra.Command{Use: "preset", Short: "Community domain lists: ru (→ direct), ai (→ vpn)"}
	ids := []string{}
	for _, p := range state.Presets {
		ids = append(ids, p.ID)
	}
	set := func(cmd *cobra.Command, id string, o state.Outbound) error {
		st, err := a.store.Settings()
		if err != nil {
			return err
		}
		if o == state.Off {
			delete(st.Presets, id)
		} else {
			st.Presets[id] = o
		}
		if err := a.change(cmd.Context(), func() error { return a.store.SaveSettings(st) }); err != nil {
			return err
		}
		a.printf("preset %s: %s\n", id, o)
		return nil
	}
	enable := &cobra.Command{
		Use:       "enable <id> [vpn|direct]",
		Short:     "Route a preset (default: its recommended outbound)",
		Args:      cobra.RangeArgs(1, 2),
		ValidArgs: ids,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := state.FindPreset(args[0])
			if err != nil {
				return err
			}
			o := p.Recommended
			if len(args) == 2 {
				if o, err = state.ParseOutbound(args[1]); err != nil {
					return err
				}
			}
			return set(cmd, p.ID, o)
		},
	}
	disable := &cobra.Command{
		Use:       "disable <id>",
		Short:     "Stop routing a preset",
		Args:      cobra.ExactArgs(1),
		ValidArgs: ids,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := state.FindPreset(args[0])
			if err != nil {
				return err
			}
			return set(cmd, p.ID, state.Off)
		},
	}
	c.AddCommand(enable, disable)
	return c
}
