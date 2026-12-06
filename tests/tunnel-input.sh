#!/usr/bin/env bash
#
# End-to-end check of what the kill switch lets in through the tunnel, against a local
# WireGuard peer. Requires docker and a kernel with WireGuard.
#
# From the peer side of the tunnel, only FIREWALL_VPN_INPUT_PORTS may be reached. The
# control server and FIREWALL_INPUT_PORTS stay reachable from the Docker network only.

set -euo pipefail

NET=sas_tunnelin
SUBNET=172.30.98.0/24
PEER_IP=172.30.98.10
SAS_IP=172.30.98.20
CLIENT_IP=172.30.98.30
VPN_PORT=40000
OTHER_PORT=40001
INPUT_PORT=8080
WAIT_SECONDS=90

cleanup() {
  docker rm -f sas_tunnelin sas_tunnelin_peer sas_tunnelin_canary sas_tunnelin_client \
    >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pass() { echo "PASS $*"; }
fail() {
  echo "FAIL $*"
  docker logs sas_tunnelin 2>&1 | tail -40
  exit 1
}

docker build -q -t sas:tunnel-input-test . >/dev/null
docker build -q -t sas-wgpeer-py - >/dev/null <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache wireguard-tools python3
EOF

genkey() { docker run --rm sas-wgpeer-py wg genkey; }
pubkey() { echo "$1" | docker run --rm -i sas-wgpeer-py wg pubkey; }

PEER_KEY="$(genkey)"
PEER_PUB="$(pubkey "$PEER_KEY")"
SAS_KEY="$(genkey)"
SAS_PUB="$(pubkey "$SAS_KEY")"

docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker run -d --name sas_tunnelin_peer --network "$NET" --ip "$PEER_IP" \
  --cap-add NET_ADMIN sas-wgpeer-py sh -c "
    echo '$PEER_KEY' > /tmp/key &&
    ip link add wg0 type wireguard &&
    wg set wg0 listen-port 51820 private-key /tmp/key peer '$SAS_PUB' allowed-ips 10.2.0.2/32 &&
    ip addr add 10.2.0.1/24 dev wg0 &&
    ip link set wg0 up &&
    exec sleep infinity" >/dev/null

docker run -d --name sas_tunnelin --network "$NET" --ip "$SAS_IP" \
  --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 \
  -e WIREGUARD_PRIVATE_KEY="$SAS_KEY" \
  -e VPN_ENDPOINT_IP="$PEER_IP" \
  -e WIREGUARD_PUBLIC_KEY="$PEER_PUB" \
  -e WIREGUARD_ADDRESSES=10.2.0.2/32 \
  -e DNS_ADDRESS=10.2.0.1 \
  -e FIREWALL_VPN_INPUT_PORTS="$VPN_PORT" \
  -e FIREWALL_INPUT_PORTS="$INPUT_PORT" \
  sas:tunnel-input-test >/dev/null
docker run -d --name sas_tunnelin_canary --network container:sas_tunnelin \
  nicolaka/netshoot sleep infinity >/dev/null
for port in "$VPN_PORT" "$OTHER_PORT" "$INPUT_PORT"; do
  docker exec -d sas_tunnelin_canary socat -u "TCP-LISTEN:$port,fork,reuseaddr" OPEN:/dev/null
done
docker run -d --name sas_tunnelin_client --network "$NET" --ip "$CLIENT_IP" \
  sas-wgpeer-py sleep infinity >/dev/null

# Connects from a container to SAS, at the address given, and fails after 3 seconds.
connects() {
  docker exec "$1" python3 -c \
    "import socket; socket.create_connection(('$2', $3), 3)" 2>/dev/null
}
handshake() {
  docker exec sas_tunnelin_peer wg show wg0 latest-handshakes | awk '{ exit $2 == 0 }'
}

for _ in $(seq "$WAIT_SECONDS"); do
  handshake && break
  sleep 1
done
handshake || fail "no WireGuard handshake with the peer"
pass "tunnel up with the local peer"

connects sas_tunnelin_peer 10.2.0.2 "$VPN_PORT" ||
  fail "FIREWALL_VPN_INPUT_PORTS port $VPN_PORT not reachable through the tunnel"
pass "FIREWALL_VPN_INPUT_PORTS port is reachable through the tunnel"

for port in "$OTHER_PORT" "$INPUT_PORT" 8000; do
  if connects sas_tunnelin_peer 10.2.0.2 "$port"; then
    fail "port $port reachable through the tunnel"
  fi
done
pass "other ports, FIREWALL_INPUT_PORTS and the control server are closed to the tunnel"

for port in "$INPUT_PORT" 8000; do
  connects sas_tunnelin_client "$SAS_IP" "$port" ||
    fail "port $port not reachable from the Docker network"
done
pass "FIREWALL_INPUT_PORTS and the control server are reachable from the Docker network"
