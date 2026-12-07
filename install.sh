#!/usr/bin/env bash
# Installs the latest tuncli release to /usr/local/bin.
set -euo pipefail

REPO="brawler2011/tuncli"

[[ $(uname -s) == Linux ]] || { echo "tuncli supports Linux only" >&2; exit 1; }
case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/tuncli.tar.gz" "https://github.com/$REPO/releases/latest/download/tuncli-linux-$arch.tar.gz"
tar -xzf "$tmp/tuncli.tar.gz" -C "$tmp"

if [[ $EUID -eq 0 ]]; then
    install -Dm755 "$tmp/tuncli-linux-$arch" /usr/local/bin/tuncli
else
    sudo install -Dm755 "$tmp/tuncli-linux-$arch" /usr/local/bin/tuncli
fi

echo "Installed /usr/local/bin/tuncli. Next:"
echo "  sudo tuncli service install --sub '<subscription-url>'"
echo "  tuncli start"
