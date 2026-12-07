# tuncli

A Linux CLI that runs a VPN from a subscription on top of
[mihomo](https://github.com/MetaCubeX/mihomo): system-wide TUN, an nftables kill
switch that blocks traffic from boot until the tunnel is up, node selection and
domain routing.

## Install

Requires systemd, nftables and mihomo 1.19 or newer (`yay -S mihomo-bin` on Arch).

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/brawler2011/tuncli/main/install.sh)"
sudo tuncli service install --sub 'https://your-subscription-url'
tuncli start
```

From source: `make build && sudo build/tuncli service install --sub '<url>'`.

See `tuncli --help` for commands.
