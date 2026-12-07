#!/usr/bin/env bash
# End-to-end test in throwaway network namespaces; touches nothing on the host.
#   test/netns-test.sh /path/to/tuncli /path/to/mihomo
#
#   client ns  (this machine): tuncli-guard.nft + mihomo TUN, bridge br0 + "container"
#   server ns  (the internet): VPN server 203.0.113.10 (mihomo shadowsocks inbound),
#              web host 198.51.100.80, LAN router 192.168.50.1
# Each HTTP fixture answers "client=<source IP>", which shows whether a request
# went through the VPN (source = server side) or directly (source = 192.168.50.2).
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
tuncli_bin=$(readlink -f "${1:?usage: netns-test.sh /path/to/tuncli /path/to/mihomo}")
mihomo=$(readlink -f "${2:?usage: netns-test.sh /path/to/tuncli /path/to/mihomo}")

if [[ ${3:-} != --inside ]]; then
    for t in ip nft unshare nsenter timeout python3 curl jq; do
        command -v "$t" >/dev/null || { echo "need $t" >&2; exit 1; }
    done
    [[ -c /dev/net/tun ]] || { echo "need /dev/net/tun" >&2; exit 1; }
    host_ns=$(readlink /proc/self/ns/net)
    exec timeout -k 5 180 env HOST_NS="$host_ns" \
        unshare --user --map-root-user --net --mount --fork --kill-child bash "$0" "$tuncli_bin" "$mihomo" --inside
fi
[[ $(readlink /proc/self/ns/net) != "$HOST_NS" ]] || { echo "refusing to run in the host netns" >&2; exit 1; }

work=$(mktemp -d /tmp/tuncli-netns-test.XXXXXX)
pids=()
cleanup() {
    local s=$?
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    if ((s != 0)); then
        echo "---- client mihomo log"; tail -n 40 "$work/client.log" 2>/dev/null || true
        echo "---- server mihomo log"; tail -n 20 "$work/server.log" 2>/dev/null || true
    fi
    rm -rf "$work"
    exit $s
}
trap cleanup EXIT

pass=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
fail() {
    echo "  FAIL $*" >&2
    { echo "---- ip rule"; ip rule; echo "---- route get"; ip route get 192.168.50.1; ip route get 198.51.100.80; echo "---- nft"; nft list ruleset | head -40; } >&2 2>&1 || true
    exit 1
}
# fetch URL [netns-pid]: prints the fixture's client= line, or "blocked"
fetch() {
    local cmd=(curl -s --max-time 3 "$1")
    if [[ -n ${2:-} ]]; then cmd=(nsenter -t "$2" -n "${cmd[@]}"); fi
    "${cmd[@]}" 2>/dev/null | sed -n 's/^client=//p' | grep . || echo blocked
}
expect() { # expect DESCRIPTION ACTUAL WANTED(regex)
    if [[ $2 =~ ^($3)$ ]]; then ok "$1 ($2)"; else fail "$1: got '$2', want '$3'"; fi
}
retry() { local i; for ((i = 0; i < 50; i++)); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.2; done; "$@"; }
spawn_ns() { unshare --net sleep infinity </dev/null >/dev/null 2>&1 & pids+=($!); ns=$!; }

# --- topology ------------------------------------------------------------------
ip link set lo up
spawn_ns; server=$ns
spawn_ns; ctr=$ns
sleep 0.2
S() { nsenter -t "$server" -n "$@"; }
C() { nsenter -t "$ctr" -n "$@"; }

ip link add lan0 type veth peer name wan0 netns "$server"
ip addr add 192.168.50.2/24 dev lan0
ip link set lan0 up
ip route add default via 192.168.50.1
S ip link set lo up
S ip addr add 192.168.50.1/24 dev wan0
S ip link set wan0 up
S ip addr add 203.0.113.10/32 dev lo
S ip addr add 198.51.100.80/32 dev lo
S ip route add 192.168.50.0/24 dev wan0 2>/dev/null || true

# Docker-like bridge with one container behind it.
echo 1 >/proc/sys/net/ipv4/ip_forward
ip link add br0 type bridge
ip addr add 172.30.0.1/24 dev br0
ip link set br0 up
ip link add veth-ctr type veth peer name eth0 netns "$ctr"
ip link set veth-ctr master br0 up
C ip link set lo up
C ip addr add 172.30.0.2/24 dev eth0
C ip link set eth0 up
C ip route add default via 172.30.0.1

# The client's resolver points at the LAN router, which runs no DNS at all:
# names only resolve if mihomo hijacks the query.
echo "nameserver 192.168.50.1" >"$work/resolv.conf"
mount --bind "$work/resolv.conf" /etc/resolv.conf
# Plain DNS only: nss-resolve would ask the host's systemd-resolved over D-Bus.
echo "hosts: files dns" >"$work/nsswitch.conf"
mount --bind "$work/nsswitch.conf" /etc/nsswitch.conf

# --- fixtures ------------------------------------------------------------------
ss_user=$(printf 'aes-128-gcm:testpass' | base64 -w0)
printf 'ss://%s@203.0.113.10:8388#node-a\nss://%s@203.0.113.10:9999#node-dead\n' "$ss_user" "$ss_user" >"$work/sub.txt"
# Started directly (nsenter execs the program), so $! is the process to kill,
# and with output in files so nothing keeps the caller's pipe open.
nsenter -t "$server" -n python3 "$here/echo_server.py" 8080 "$work/sub.txt" >"$work/http-server.log" 2>&1 &
pids+=($!)
nsenter -t "$ctr" -n python3 "$here/echo_server.py" 8080 /dev/null >"$work/http-ctr.log" 2>&1 &
pids+=($!)

mkdir -p "$work/server-home"
cat >"$work/server.yaml" <<'EOF'
log-level: warning
mode: rule
hosts:
  target.test: 198.51.100.80
listeners:
  - name: ss-in
    type: shadowsocks
    listen: 203.0.113.10
    port: 8388
    cipher: aes-128-gcm
    password: testpass
rules:
  - MATCH,DIRECT
EOF
nsenter -t "$server" -n "$mihomo" -d "$work/server-home" -f "$work/server.yaml" >"$work/server.log" 2>&1 &
pids+=($!)
retry S bash -c 'exec 3<>/dev/tcp/203.0.113.10/8388'
retry S curl -s --max-time 1 http://198.51.100.80:8080/
retry curl -s --max-time 1 http://172.30.0.2:8080/

# --- client state, as /etc/tuncli would hold it -------------------------------------
export TUNCLI_ETC=$work/etc TUNCLI_HOME=$work/home TUNCLI_SOCK=$work/mihomo.sock TUNCLI_SYSTEMD=0 TUNCLI_MIHOMO=$mihomo
mkdir -p "$TUNCLI_ETC" "$TUNCLI_HOME"
tuncli() { "$tuncli_bin" "$@"; }
tuncli update http://203.0.113.10:8080/sub >/dev/null
start_client() {
    tuncli render --write
    "$mihomo" -d "$TUNCLI_HOME" -f "$TUNCLI_ETC/config.yaml" >>"$work/client.log" 2>&1 &
    client=$!
    pids+=($client)
    retry tuncli status
    retry bash -c "ip link show tuncli0"
    retry bash -c "curl -s --max-time 1 http://198.51.100.80:8080/ | grep -q client="
}

echo "kill switch, before mihomo starts"
tuncli guard up
expect "internet blocked" "$(fetch http://198.51.100.80:8080/)" blocked
expect "LAN reachable" "$(fetch http://192.168.50.1:8080/)" 192.168.50.2
dns_blocked=$(timeout 3 bash -c 'exec 3<>/dev/tcp/192.168.50.1/53' 2>&1 && echo open || echo blocked)
expect "DNS to LAN router blocked" "$dns_blocked" blocked
expect "bridge (Docker) reachable" "$(fetch http://172.30.0.2:8080/)" 172.30.0.1

echo "connected (TUN)"
start_client
tuncli select node-a >/dev/null
[[ $(tuncli status --json | jq -r '.running, .node, .nodes' | paste -sd' ') == "true node-a 2" ]] && ok "status --json" || fail "status --json: $(tuncli status --json)"
expect "internet via VPN" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"
expect "domain via fake-ip + DNS hijack" "$(fetch http://target.test:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"
expect "LAN direct" "$(fetch http://192.168.50.1:8080/)" 192.168.50.2
# NetworkManager's connectivity check binds its socket to the uplink.
bound=$(curl -s --max-time 3 --interface lan0 http://target.test:8080/ | sed -n 's/^client=//p' | grep . || echo blocked)
expect "socket bound to uplink, fake-ip domain, via VPN" "$bound" "198.51.100.80|203.0.113.10|192.168.50.1"
bound=$(curl -s --max-time 3 --interface lan0 http://198.51.100.80:8080/ | sed -n 's/^client=//p' | grep . || echo blocked)
expect "socket bound to uplink, real IP, still blocked" "$bound" blocked
redir_lan=$(S timeout 3 bash -c 'exec 3<>/dev/tcp/192.168.50.2/2081' 2>&1 && echo open || echo blocked)
expect "redir port closed to the LAN" "$redir_lan" blocked
expect "bridge (Docker) reachable" "$(fetch http://172.30.0.2:8080/)" 172.30.0.1
expect "container internet via VPN" "$(fetch http://198.51.100.80:8080/ "$ctr")" "198.51.100.80|203.0.113.10|192.168.50.1"
expect "SOCKS5 127.0.0.1:2080" "$(curl -s --max-time 3 -x socks5h://127.0.0.1:2080 http://target.test:8080/ | sed -n 's/^client=//p')" "198.51.100.80|203.0.113.10|192.168.50.1"
nodes=$(tuncli list)
[[ $nodes == *node-a* && $nodes == *node-dead* ]] && ok "tuncli list shows subscription nodes" || fail "tuncli list: $nodes"

echo "node switching"
tuncli select dead >/dev/null
[[ $(tuncli status --json | jq -r .node) == node-dead ]] && ok "select by part of the name" || fail "select dead"
expect "dead node: traffic blocked, no leak" "$(fetch http://198.51.100.80:8080/)" blocked
tuncli select 2 >/dev/null
[[ $(tuncli status --json | jq -r .node) == node-a ]] && ok "select by list number" || fail "select 2: $(tuncli list)"
expect "back on node-a" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"

echo "routing"
tuncli default direct >/dev/null
retry bash -c '[[ $(curl -s --max-time 1 http://198.51.100.80:8080/) == client=192.168.50.2 ]]' || true
expect "default direct (hot reload)" "$(fetch http://198.51.100.80:8080/)" 192.168.50.2
tuncli default vpn >/dev/null
retry bash -c '[[ $(curl -s --max-time 1 http://198.51.100.80:8080/) != client=192.168.50.2 ]]' || true
expect "default vpn again" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"
tuncli rule add target.test direct >/dev/null
grep -qE '^ *- DOMAIN,target.test,DIRECT$' "$TUNCLI_ETC/config.yaml" && ok "rule add renders DOMAIN rule" || fail "rule not rendered"
tuncli rule remove target.test >/dev/null
tuncli rule add пример.рф vpn --suffix >/dev/null
grep -qE '^ *- DOMAIN-SUFFIX,xn--e1afmkfd.xn--p1ai,PROXY$' "$TUNCLI_ETC/config.yaml" && ok "IDN rule as punycode" || fail "IDN rule: $(grep xn-- "$TUNCLI_ETC/config.yaml")"
tuncli rule remove пример.рф --suffix >/dev/null

echo "config validation"
printf '#!/bin/sh\necho "Mihomo Meta v1.18.5 linux amd64"\n' >"$work/old-mihomo"
chmod +x "$work/old-mihomo"
cfg_before=$(sha256sum <"$TUNCLI_ETC/config.yaml")
if TUNCLI_MIHOMO=$work/old-mihomo tuncli default direct >/dev/null 2>"$work/err"; then fail "old mihomo accepted"; fi
grep -q "too old" "$work/err" && ok "too-old mihomo rejected" || fail "error: $(cat "$work/err")"
[[ $(sha256sum <"$TUNCLI_ETC/config.yaml") == "$cfg_before" ]] && ok "config.yaml untouched" || fail "config.yaml changed"
[[ $(tuncli status --json | jq -r .default) == vpn ]] && ok "settings rolled back" || fail "settings not rolled back"
expect "still via VPN" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"

echo "mihomo crash"
kill -9 "$client"
wait "$client" 2>/dev/null || true
sleep 0.5
expect "internet blocked after crash (fail-closed)" "$(fetch http://198.51.100.80:8080/)" blocked
expect "container blocked after crash" "$(fetch http://198.51.100.80:8080/ "$ctr")" blocked
bound=$(curl -s --max-time 3 --interface lan0 http://198.18.0.4:8080/ | sed -n 's/^client=//p' | grep . || echo blocked)
expect "socket bound to uplink blocked after crash" "$bound" blocked
start_client
expect "recovers after restart" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"

echo "proxy mode"
tuncli mode proxy >/dev/null
retry bash -c '! ip link show tuncli0'
nft list table inet tuncli_guard >/dev/null 2>&1 && fail "guard still loaded in proxy mode" || ok "guard removed in proxy mode"
expect "system traffic direct, guard off" "$(fetch http://198.51.100.80:8080/)" 192.168.50.2
expect "SOCKS5 still via VPN" "$(curl -s --max-time 3 -x socks5h://127.0.0.1:2080 http://target.test:8080/ | sed -n 's/^client=//p')" "198.51.100.80|203.0.113.10|192.168.50.1"

echo "back to tun mode"
tuncli mode tun >/dev/null
retry bash -c 'ip link show tuncli0'
retry bash -c '[[ $(curl -s --max-time 1 http://198.51.100.80:8080/) != client=192.168.50.2 ]]' || true
expect "internet via VPN again" "$(fetch http://198.51.100.80:8080/)" "198.51.100.80|203.0.113.10|192.168.50.1"
nft list table inet tuncli_guard >/dev/null 2>&1 && ok "guard back in tun mode" || fail "guard missing in tun mode"

echo "PASS ($pass checks)"
