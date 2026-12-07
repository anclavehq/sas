#!/usr/bin/env bash
#
# End-to-end check of WIREGUARD_CONF_DIR against a local WireGuard peer, no VPN account
# needed. Requires docker and a kernel with WireGuard.
#
# The directory holds a file for an unreachable server and one for the live peer, each
# with its own private key, and the peer only accepts the live file's key. The live peer
# listens on another port than VPN_ENDPOINT_PORT, so the kill switch must follow the
# file. SAS must end up on the live peer, serve a healthy tunnel, and keep traffic
# sealed once the peer goes away.

set -euo pipefail

NET=sas_confdir
SUBNET=172.30.99.0/24
LIVE_IP=172.30.99.10
DEAD_IP=172.30.99.11
SAS_IP=172.30.99.20
LIVE_PORT=51821
WAIT_SECONDS=90
# Under the repository: Docker Desktop does not share the system temporary directory.
mkdir -p target
WORK="$(mktemp -d "$PWD/target/conf-dir.XXXXXX")"

cleanup() {
  docker rm -f sas_confdir sas_confdir_peer sas_confdir_canary >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS $*"; }
fail() {
  echo "FAIL $*"
  docker logs sas_confdir 2>&1 | tail -40
  exit 1
}

docker build -q -t sas:conf-dir-test . >/dev/null
docker build -q -t sas-wgpeer - >/dev/null <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache wireguard-tools iptables
EOF

genkey() { docker run --rm sas-wgpeer wg genkey; }
pubkey() { echo "$1" | docker run --rm -i sas-wgpeer wg pubkey; }

PEER_KEY="$(genkey)"
PEER_PUB="$(pubkey "$PEER_KEY")"
LIVE_KEY="$(genkey)"
LIVE_PUB="$(pubkey "$LIVE_KEY")"
DEAD_KEY="$(genkey)"

docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker run -d --name sas_confdir_peer --network "$NET" --ip "$LIVE_IP" \
  --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 sas-wgpeer sh -c "
    echo '$PEER_KEY' > /tmp/key &&
    ip link add wg0 type wireguard &&
    wg set wg0 listen-port $LIVE_PORT private-key /tmp/key peer '$LIVE_PUB' allowed-ips 10.2.0.2/32 &&
    ip addr add 10.2.0.1/24 dev wg0 &&
    ip link set wg0 up &&
    iptables -t nat -A POSTROUTING -s 10.2.0.0/24 -o eth0 -j MASQUERADE &&
    exec sleep infinity" >/dev/null

conf() {
  printf '[Interface]\n# Key for sas\nPrivateKey = %s\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s:%s\n' \
    "$1" "$PEER_PUB" "$2" "$3"
}
mkdir "$WORK/conf"
conf "$LIVE_KEY" "$LIVE_IP" "$LIVE_PORT" >"$WORK/conf/live.conf"
conf "$DEAD_KEY" "$DEAD_IP" 51820 >"$WORK/conf/dead.conf"
echo "not a WireGuard file" >"$WORK/conf/README.md"
chmod -R a+rX "$WORK"

docker run -d --name sas_confdir --network "$NET" --ip "$SAS_IP" \
  --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 \
  -v "$WORK/conf:/conf:ro" \
  -e VPN_SERVICE_PROVIDER=protonvpn \
  -e WIREGUARD_CONF_DIR=/conf \
  -e HEALTHCHECK_INTERVAL=2 \
  -e RECONNECT_FAIL_THRESHOLD=1 \
  -e FAILOVER_THRESHOLD=1 \
  -e FAILOVER_BAD_TTL=1 \
  sas:conf-dir-test >/dev/null
docker run -d --name sas_confdir_canary --network container:sas_confdir \
  nicolaka/netshoot sleep infinity >/dev/null

control() { docker exec sas_confdir_canary curl -s --max-time 3 "$@" || true; }
status() { control http://127.0.0.1:8000/v1/vpn/status; }
health_code() { control -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/health; }
running_on() { [[ "$(status)" == *"\"$1\""* && "$(status)" == *running* ]]; }

wait_for() {
  for _ in $(seq "$WAIT_SECONDS"); do
    "$@" && return 0
    sleep 1
  done
  return 1
}
healthy() { [ "$(health_code)" = 200 ]; }

wait_for running_on "$LIVE_IP" || fail "tunnel to the live peer not running: $(status)"
pass "tunnel runs on the live peer with its own file's private key"

wait_for healthy || fail "/health is $(health_code), expected 200"
pass "/health answers 200 through the tunnel"

control -X POST http://127.0.0.1:8000/v1/vpn/rotate >/dev/null
on_endpoint() { [[ "$(status)" == *"\"$1\""* ]]; }
wait_for on_endpoint "$DEAD_IP" || fail "rotate did not move to the other file: $(status)"
pass "rotate moves to the server of the other file"

wait_for running_on "$LIVE_IP" || fail "no failover back to the live peer: $(status)"
wait_for healthy || fail "/health is $(health_code) after failover, expected 200"
pass "fails over from the unreachable server back to the live peer"

docker stop sas_confdir_peer >/dev/null
if docker exec sas_confdir_canary curl -sk -o /dev/null --max-time 5 https://1.1.1.1; then
  fail "traffic left the container with the peer down"
fi
pass "traffic stays sealed with the peer down"
