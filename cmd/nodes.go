package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/brawler2011/tuncli/internal/render"
	"github.com/brawler2011/tuncli/internal/state"
)

func (a *app) updateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "update [url]",
		Short: "Refresh the subscription, or replace its URL",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 1 {
				if err := state.ValidateURL(args[0]); err != nil {
					return err
				}
				if err := a.change(ctx, func() error { return a.store.SetSubscription(args[0]) }); err != nil {
					return err
				}
				if !a.api.Running(ctx) {
					a.printf("subscription saved; run 'tuncli start'\n")
					return nil
				}
			}
			if !a.api.Running(ctx) {
				return errors.New("VPN is not running: the subscription is fetched by mihomo, run 'tuncli start'")
			}
			if err := a.api.UpdateProvider(ctx, render.ProviderName); err != nil {
				return err
			}
			return a.printNodes(ctx)
		},
	}
}

func (a *app) listCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "Nodes with their last measured latency (* = selected)",
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return a.printNodes(cmd.Context()) },
	}
}

func (a *app) pingCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ping",
		Short: "Measure the latency of every node, then list them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			// Failed nodes come back as errors for the whole call; the per-node
			// result is in each node's history either way.
			_, _ = a.api.GroupDelay(ctx, render.GroupSelect, render.ProbeURL, 5*time.Second)
			return a.printNodes(ctx)
		},
	}
}

type node struct {
	Index    int
	Name     string
	Type     string
	Delay    int
	Selected bool
}

func (a *app) nodes(ctx context.Context) ([]node, string, error) {
	g, err := a.api.Proxy(ctx, render.GroupSelect)
	if err != nil {
		return nil, "", err
	}
	prov, err := a.api.Provider(ctx, render.ProviderName)
	if err != nil {
		return nil, "", err
	}
	byName := map[string]int{}
	for i, p := range prov.Proxies {
		byName[p.Name] = i
	}
	auto := ""
	var out []node
	for i, name := range g.All {
		n := node{Index: i + 1, Name: name, Selected: name == g.Now}
		if name == render.GroupAuto {
			if p, err := a.api.Proxy(ctx, render.GroupAuto); err == nil {
				auto = p.Now
				n.Type, n.Delay = "fastest: "+p.Now, p.LastDelay()
			}
		} else if j, ok := byName[name]; ok {
			n.Type, n.Delay = prov.Proxies[j].Type, prov.Proxies[j].LastDelay()
		}
		out = append(out, n)
	}
	return out, auto, nil
}

func (a *app) printNodes(ctx context.Context) error {
	nodes, _, err := a.nodes(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
	for _, n := range nodes {
		mark, delay := " ", "-"
		if n.Selected {
			mark = "*"
		}
		if n.Delay > 0 {
			delay = fmt.Sprintf("%d ms", n.Delay)
		}
		fmt.Fprintf(w, "%s %d\t%s\t%s\t%s\n", mark, n.Index, n.Name, n.Type, delay)
	}
	return w.Flush()
}

// resolveNode accepts a list number, an exact name, or a unique
// case-insensitive part of a name.
func resolveNode(nodes []node, q string) (string, error) {
	if i, err := strconv.Atoi(q); err == nil {
		if i < 1 || i > len(nodes) {
			return "", fmt.Errorf("no node number %d (1-%d, see 'tuncli list')", i, len(nodes))
		}
		return nodes[i-1].Name, nil
	}
	var matches []string
	for _, n := range nodes {
		if n.Name == q {
			return n.Name, nil
		}
		if strings.Contains(strings.ToLower(n.Name), strings.ToLower(q)) {
			matches = append(matches, n.Name)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no node matches %q (see 'tuncli list')", q)
	case 1:
		return matches[0], nil
	}
	return "", fmt.Errorf("%q matches several nodes: %s", q, strings.Join(matches, ", "))
}

func (a *app) selectCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "select [number|name]",
		Aliases: []string{"use"},
		Short:   "Choose a node (interactive without an argument; AUTO = fastest)",
		Args:    cobra.MaximumNArgs(1),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			nodes, _, err := a.nodes(cmd.Context())
			if err != nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var names []string
			for _, n := range nodes {
				names = append(names, n.Name)
			}
			return names, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			nodes, _, err := a.nodes(ctx)
			if err != nil {
				return err
			}
			var name string
			if len(args) == 1 {
				if name, err = resolveNode(nodes, args[0]); err != nil {
					return err
				}
			} else if name, err = a.pickNode(nodes); err != nil || name == "" {
				return err
			}
			if err := a.api.Select(ctx, render.GroupSelect, name); err != nil {
				return err
			}
			// Drop connections still going through the previous node.
			_ = a.api.CloseConnections(ctx)
			a.printf("node: %s\n", name)
			return nil
		},
	}
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// pickNode asks interactively: fzf when available, a numbered prompt otherwise.
func (a *app) pickNode(nodes []node) (string, error) {
	if !isTerminal(os.Stdin) {
		return "", errors.New("pass a node number or name (see 'tuncli list')")
	}
	if fzf, err := exec.LookPath("fzf"); err == nil {
		var in strings.Builder
		for _, n := range nodes {
			fmt.Fprintf(&in, "%s\t%s\n", n.Name, n.Type)
		}
		c := exec.Command(fzf, "--prompt=node> ", "--height=40%", "--reverse", "--delimiter=\t", "--with-nth=1,2")
		c.Stdin, c.Stderr = strings.NewReader(in.String()), os.Stderr
		out, err := c.Output()
		if err != nil {
			return "", nil // cancelled
		}
		name, _, _ := strings.Cut(strings.TrimRight(string(out), "\n"), "\t")
		return name, nil
	}
	ctx := context.Background()
	if err := a.printNodes(ctx); err != nil {
		return "", err
	}
	fmt.Fprint(a.out, "node number: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return "", nil
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", nil
	}
	return resolveNode(nodes, line)
}
