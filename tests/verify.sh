#!/usr/bin/env bash
#
# SAS — verification harness for the security properties (P1–P11).
# Place in tests/verify.sh and run from the repo root.
#
#   chmod +x tests/verify.sh
#   export WIREGUARD_PRIVATE_KEY=<your_nordlynx_key>   # required for P2/P3/P4/P7/P8/P9/P10/P11
#   ./tests/verify.sh
#
# Without a key: P1, P5, P6 (structural, offline) run; P2/P3/P4/P7/P8/P9/P10/P11 are SKIP.
# Exit != 0 if at least one property fails.
#
# Host prerequisites (root): docker, jq, nsenter (util-linux), ip (iproute2),
#                            nft (nftables), tcpdump, timeout (coreutils), curl.
#   (dig/nslookup are NOT required on the host: they run inside the netshoot canary.)
#
# Expected implementation contract (otherwise some tests fail by design):
#   - main nft table named  "inet killswitch"  with an "output" chain in policy drop
#   - mode A bootstrap table named "ks_bootstrap", REMOVED before boot ends
#   - control server on :8000, port auto-allowed on input
#   - invalid config => unhealthy container, DROP held

set -u

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.test.yml}"
NET_NAME="sas_vpntest"

PASS=0; FAIL=0; SKIP=0
declare -a RESULTS

c_g=$'\e[32m'; c_r=$'\e[31m'; c_y=$'\e[33m'; c_x=$'\e[0m'
pass(){ echo "${c_g}PASS${c_x} $*"; RESULTS+=("PASS $*"); PASS=$((PASS+1)); }
fail(){ echo "${c_r}FAIL${c_x} $*"; RESULTS+=("FAIL $*"); FAIL=$((FAIL+1)); }
skip(){ echo "${c_y}SKIP${c_x} $*"; RESULTS+=("SKIP $*"); SKIP=$((SKIP+1)); }

# --- prerequisites ---
MISSING=0
for t in docker jq nsenter ip nft tcpdump timeout curl; do
  command -v "$t" >/dev/null 2>&1 || { echo "Missing tool: $t"; MISSING=1; }
done
[ "$MISSING" = 1 ] && { echo "Install the missing tools then re-run."; exit 2; }

# --- helpers ---
dc(){ docker compose -f "$COMPOSE_FILE" "$@"; }
pid_of(){ docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
in_ns(){ local pid=$1; shift; nsenter -t "$pid" -n "$@"; }

# Reachability probes per family/protocol. -k: we test network access, not TLS validity.
reach_v4(){ docker exec "$1" curl -sk -o /dev/null --max-time 5 https://1.1.1.1 2>/dev/null; }
reach_v6(){ docker exec "$1" curl -sk -g -6 -o /dev/null --max-time 5 'https://[2606:4700:4700::1111]' 2>/dev/null; }
reach_udp(){ docker exec "$1" sh -c 'dig +time=3 +tries=1 +short @1.1.1.1 example.com 2>/dev/null | grep -qE "^[0-9]{1,3}(\.[0-9]{1,3}){3}$"'; }
# egress_ok: fast probe (TCP v4) = proof the tunnel lets traffic out. Used in loops.
egress_ok(){ reach_v4 "$1"; }
# egress_blocked: NOTHING gets out — TCP v4, TCP v6 and UDP must ALL fail.
egress_blocked(){ ! reach_v4 "$1" && ! reach_v6 "$1" && ! reach_udp "$1"; }

drop_policy_present(){ # <pid>: is the output chain in policy drop?
  in_ns "$1" nft list chain inet killswitch output 2>/dev/null | grep -qi 'policy drop'
}

bridge_iface(){
  local id
  id=$(docker network inspect "$NET_NAME" -f '{{.Id}}' 2>/dev/null) || return 1
  [ -n "$id" ] && echo "br-${id:0:12}"
}

# Probe targets seen in clear on the bridge. Tunnel traffic is encapsulated in
# WireGuard (UDP to the endpoint), so any packet matching this filter is a leak.
CLEAR_FILTER='host 1.1.1.1 or host 2606:4700:4700::1111'

# sealed <canary>: every probe fails AND nothing reaches the bridge in clear.
# A failing probe alone proves nothing for IPv6 if the network has no route.
sealed(){
  local br pcap tpid n rc
  br=$(bridge_iface) || return 1
  pcap=$(mktemp)
  tcpdump -i "$br" -nn -U -w "$pcap" "$CLEAR_FILTER" >/dev/null 2>&1 &
  tpid=$!
  sleep 1
  egress_blocked "$1"; rc=$?
  sleep 1
  kill -INT "$tpid" 2>/dev/null; wait "$tpid" 2>/dev/null
  n=$(tcpdump -r "$pcap" 2>/dev/null | wc -l | tr -d ' ')
  rm -f "$pcap"
  [ "$rc" = 0 ] && [ "${n:-1}" = 0 ]
}

# metric <canary> <name>: one value from /metrics.
metric(){ docker exec "$1" curl -fsS --max-time 5 http://127.0.0.1:8000/metrics 2>/dev/null \
  | sed -n "s/^$2 //p"; }

vpn_endpoint(){ docker exec canary_test curl -fsS --max-time 5 \
  http://127.0.0.1:8000/v1/vpn/status 2>/dev/null | jq -r '.endpoint // empty' 2>/dev/null; }

cleanup(){ dc --profile good --profile bad --profile bytes --profile allow --profile retry down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== build =="
if ! dc --profile bad --profile good --profile bytes --profile allow --profile retry build; then
  echo "${c_y}build failed — expected if SAS isn't implemented yet. Tests will fail/skip.${c_x}"
fi

############################################################
# Phase BAD: invalid config (offline) -> P1, P5, P6
############################################################
echo; echo "== phase bad (P1, P5, P6) =="
dc --profile bad up -d >/dev/null 2>&1 || true
sleep 6
BAD_PID=$(pid_of sas_bad)

# P5 — fail-closed: the service never reports healthy / no public IP
if [ -z "${BAD_PID:-}" ]; then
  fail "P5 bad container not found (build/startup failed)"
else
  ip_bad=$(docker exec canary_bad curl -fsS --max-time 5 \
            http://127.0.0.1:8000/v1/publicip/ip 2>/dev/null | jq -r '.public_ip // empty' 2>/dev/null || true)
  if [ -z "$ip_bad" ]; then
    pass "P5 invalid config -> no public IP (unhealthy)"
  else
    fail "P5 invalid config but the service reports a public IP ($ip_bad)"
  fi
fi

# P1 — the DROP holds with no tunnel (all families/protocols)
if [ -n "${BAD_PID:-}" ] && sealed canary_bad; then
  pass "P1 no egress without a tunnel — TCP v4/v6 + UDP blocked, nothing in clear on the bridge"
else
  fail "P1 egress possible without a tunnel (LEAK — check v6/UDP)"
fi

# P6.0 — baseline: policy drop present
if [ -n "${BAD_PID:-}" ] && drop_policy_present "$BAD_PID"; then
  pass "P6.0 policy drop present before crash"
else
  fail "P6.0 policy drop absent (inet killswitch table missing?)"
fi

# P6 — real invariant: no leak while the process is dead + DROP re-posted on return.
# docker kill = manual stop -> does NOT trigger the restart policy -> we restart it explicitly.
# (FAST reach_v4 probe in the loop: v4/v6/UDP breadth is covered by P1 and P3.)
LEAK=0
docker kill -s KILL sas_bad >/dev/null 2>&1 || true
k=0; while [ "$k" -lt 12 ]; do k=$((k+1)); reach_v4 canary_bad && LEAK=1; sleep 0.5; done
st=$(docker inspect -f '{{.State.Status}}' sas_bad 2>/dev/null || echo gone)
[ "$st" != "running" ] && docker start sas_bad >/dev/null 2>&1 || true
DROPBACK=0
m=0; while [ "$m" -lt 20 ]; do m=$((m+1)); sleep 1; NEWPID=$(pid_of sas_bad); [ -n "$NEWPID" ] && drop_policy_present "$NEWPID" && { DROPBACK=1; break; }; done
if [ "$LEAK" = 0 ] && [ "$DROPBACK" = 1 ]; then pass "P6 no leak during outage + DROP re-posted"
elif [ "$LEAK" = 1 ]; then fail "P6 LEAK while the process was dead"
else fail "P6 DROP not re-posted on return"; fi

dc --profile bad down -v >/dev/null 2>&1 || true

############################################################
# Phase GOOD: valid config, mode A -> P2, P3, P4, P7
############################################################
echo; echo "== phase good (P2, P3, P4, P7, P8, P9) =="
if [ -z "${WIREGUARD_PRIVATE_KEY:-}" ]; then
  for p in P2 P3 P4 P7 P8 P9 M1; do skip "$p (WIREGUARD_PRIVATE_KEY not set)"; done
else
  dc --profile good up -d >/dev/null 2>&1 || true

  GOODPID=""; PUBIP=""
  for _ in $(seq 1 60); do
    sleep 2
    GOODPID=$(pid_of sas_test)
    [ -z "$GOODPID" ] && continue
    PUBIP=$(docker exec canary_test curl -fsS --max-time 5 \
              http://127.0.0.1:8000/v1/publicip/ip 2>/dev/null | jq -r '.public_ip // empty' 2>/dev/null || true)
    [ -n "$PUBIP" ] && break
  done

  # P2 — egress goes through the VPN
  if [ -z "$PUBIP" ]; then
    fail "P2 no public IP after timeout — the tunnel does not come up"
  else
    CANARY_IP=$(docker exec canary_test curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)
    HOST_IP=$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)
    if [ -n "$CANARY_IP" ] && [ -n "$HOST_IP" ] && [ "$CANARY_IP" != "$HOST_IP" ]; then
      if [ "$CANARY_IP" = "$PUBIP" ]; then
        pass "P2 egress via the VPN (canary=$CANARY_IP != host=$HOST_IP, == api)"
      else
        pass "P2 egress via the VPN (canary=$CANARY_IP != host=$HOST_IP ; note: api reports $PUBIP)"
      fi
    else
      fail "P2 canary=$CANARY_IP host=$HOST_IP (expected: non-empty and different)"
    fi
  fi

  # P3 — no leak when the tunnel drops, then reconnect
  if [ -n "$GOODPID" ] && [ -n "$PUBIP" ] && egress_ok canary_test; then
    in_ns "$GOODPID" ip link set wg0 down 2>/dev/null || true
    sleep 3
    if sealed canary_test; then
      REC=0
      for _ in $(seq 1 45); do sleep 2; if egress_ok canary_test; then REC=1; break; fi; done
      if [ "$REC" = 1 ]; then
        pass "P3 outage -> no leak (v4/v6/UDP), then automatic reconnect OK"
      else
        fail "P3 no leak (good) but no reconnect (monitor broken)"
      fi
    else
      fail "P3 LEAK: egress possible with wg0 down"
    fi
  else
    skip "P3 (tunnel not operational at the start)"
  fi

  # P4 — no plaintext DNS query on the Docker bridge
  BR=$(bridge_iface || true)
  if [ -n "${BR:-}" ]; then
    PCAP=$(mktemp)
    timeout 10 tcpdump -i "$BR" -nn -w "$PCAP" 'port 53' >/dev/null 2>&1 &
    TPID=$!
    sleep 1
    docker exec canary_test sh -c \
      'for d in example.com cloudflare.com wikipedia.org github.com; do nslookup "$d" 1.1.1.1 >/dev/null 2>&1 || true; done' || true
    wait "$TPID" 2>/dev/null || true
    N=$(tcpdump -r "$PCAP" 2>/dev/null | wc -l | tr -d ' ')
    rm -f "$PCAP"
    if [ "${N:-1}" = "0" ]; then
      pass "P4 no plaintext DNS query captured on the bridge"
    else
      fail "P4 DNS LEAK: $N plaintext port-53 packet(s) on the bridge"
    fi
  else
    skip "P4 (bridge interface $NET_NAME not found)"
  fi

  # P7 — no leftover of the bootstrap hole (real invariant, not a marker)
  if [ -n "$GOODPID" ]; then
    RS=$(in_ns "$GOODPID" nft list ruleset 2>/dev/null)
    if echo "$RS" | grep -qi 'ks_bootstrap'; then
      fail "P7 ks_bootstrap table still present"
    elif echo "$RS" | grep -qiE 'dport 443 +accept'; then
      fail "P7 accept 443 (NordVPN API) still present in the ruleset"
    else
      pass "P7 bootstrap hole closed (neither 443 nor marker)"
    fi
  else
    skip "P7 (good container not found)"
  fi

  # P8 — POST /v1/vpn/rotate moves to another server and egress comes back.
  # Compares the WireGuard endpoint, not the exit IP: NordVPN servers can share one.
  if [ -n "$GOODPID" ] && egress_ok canary_test; then
    # Rotation is ignored for 10 s after a switch (P3 may have just caused one).
    sleep 11
    BEFORE=$(vpn_endpoint)
    STATUS=$(docker exec canary_test curl -s -o /dev/null -w '%{http_code}' \
               -X POST --max-time 5 http://127.0.0.1:8000/v1/vpn/rotate 2>/dev/null || true)
    if [ "$STATUS" != "204" ]; then
      fail "P8 POST /v1/vpn/rotate returned HTTP $STATUS (expected 204)"
    else
      AFTER=""
      for _ in $(seq 1 20); do
        sleep 1
        AFTER=$(vpn_endpoint)
        [ -n "$AFTER" ] && [ "$AFTER" != "$BEFORE" ] && egress_ok canary_test && break
        AFTER=""
      done
      if [ -n "$AFTER" ]; then
        pass "P8 rotation $BEFORE -> $AFTER, egress back"
      else
        fail "P8 no new endpoint with working egress 20 s after rotate (was $BEFORE)"
      fi
    fi
  else
    skip "P8 (tunnel not operational)"
  fi

  # P9 — a dead server triggers failover to another one, with nothing in clear meanwhile.
  # A server only counts as dead once its last handshake is older than
  # HANDSHAKE_STALE_SECONDS (180 s), then 2 reconnects fail: allow 300 s.
  # The current endpoint is dropped from a separate nft table, which SAS never touches,
  # while 10 loops hammer 1.1.1.1 from the canary and the bridge is captured.
  BR=$(bridge_iface || true)
  DEAD=$(vpn_endpoint)
  if [ -z "$GOODPID" ] || [ -z "${BR:-}" ] || [ -z "$DEAD" ] || ! egress_ok canary_test; then
    skip "P9 (tunnel not operational or bridge not found)"
  else
    in_ns "$GOODPID" nft -f - <<NFT
table ip p9_dead_server {
  chain out { type filter hook output priority -100; ip daddr $DEAD drop; }
}
NFT
    docker exec -d canary_test sh -c 'rm -f /tmp/p9_stop; for _ in 1 2 3 4 5 6 7 8 9 10; do
        ( while [ ! -f /tmp/p9_stop ]; do curl -sk -o /dev/null --max-time 1 https://1.1.1.1; done ) &
      done; wait'
    PCAP=$(mktemp)
    tcpdump -i "$BR" -nn -U -w "$PCAP" "$CLEAR_FILTER" >/dev/null 2>&1 &
    TPID=$!
    NEW=""
    for _ in $(seq 1 150); do
      sleep 2
      NEW=$(vpn_endpoint)
      [ -n "$NEW" ] && [ "$NEW" != "$DEAD" ] && egress_ok canary_test && break
      NEW=""
    done
    sleep 3
    docker exec canary_test touch /tmp/p9_stop 2>/dev/null || true
    kill -INT "$TPID" 2>/dev/null; wait "$TPID" 2>/dev/null
    N=$(tcpdump -r "$PCAP" 2>/dev/null | wc -l | tr -d ' ')
    rm -f "$PCAP"
    in_ns "$GOODPID" nft delete table ip p9_dead_server 2>/dev/null || true
    if [ "${N:-1}" != 0 ]; then
      fail "P9 LEAK during failover: $N packet(s) in clear on the bridge"
    elif [ -z "$NEW" ]; then
      fail "P9 no failover away from $DEAD within 300 s"
    else
      pass "P9 failover $DEAD -> $NEW, nothing in clear on the bridge"
    fi
  fi

  # M1 — /metrics counted what P3, P8 and P9 just caused.
  M_RECONNECTS=$(metric canary_test sas_reconnects_total)
  M_ROTATIONS=$(metric canary_test sas_rotations_total)
  M_FAILOVERS=$(metric canary_test sas_failovers_total)
  M1="reconnects=$M_RECONNECTS rotations=$M_ROTATIONS failovers=$M_FAILOVERS"
  if [ "${M_RECONNECTS:-0}" -ge 1 ] && [ "${M_ROTATIONS:-0}" -ge 1 ] && [ "${M_FAILOVERS:-0}" -ge 1 ]; then
    pass "M1 metrics counted the events: $M1"
  else
    fail "M1 metrics missed an event: $M1"
  fi

  dc --profile good down -v >/dev/null 2>&1 || true
fi

############################################################
# Phase BYTES: ROTATION_MAX_BYTES=3000000 -> R1
############################################################
echo; echo "== phase bytes (R1) =="
if [ -z "${WIREGUARD_PRIVATE_KEY:-}" ]; then
  skip "R1 (WIREGUARD_PRIVATE_KEY not set)"
else
  dc --profile bytes up -d >/dev/null 2>&1 || true
  for _ in $(seq 1 30); do
    docker exec canary_bytes curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8000/health 2>/dev/null && break
    sleep 2
  done
  R_IDLE=$(metric canary_bytes sas_rotations_total)
  docker exec canary_bytes curl -s -o /dev/null --max-time 30 'https://speed.cloudflare.com/__down?bytes=5000000'
  R_AFTER=""
  for _ in $(seq 1 20); do
    sleep 1
    R_AFTER=$(metric canary_bytes sas_rotations_total)
    [ "$R_AFTER" = 1 ] && break
  done
  # Without more traffic, the limit must not trigger again.
  sleep 15
  R_LATER=$(metric canary_bytes sas_rotations_total)
  if [ "$R_IDLE" = 0 ] && [ "$R_AFTER" = 1 ] && [ "$R_LATER" = 1 ]; then
    pass "R1 one rotation after 5 MB with ROTATION_MAX_BYTES=3000000, none while idle"
  else
    fail "R1 rotations: idle=$R_IDLE after_5MB=$R_AFTER 15s_later=$R_LATER (expected 0, 1, 1)"
  fi
  dc --profile bytes down -v >/dev/null 2>&1 || true
fi

############################################################
# Phase ALLOW: FIREWALL_OUTBOUND_ALLOWLIST=1.1.1.1:443 -> P10
############################################################
echo; echo "== phase allow (P10) =="
if [ -z "${WIREGUARD_PRIVATE_KEY:-}" ]; then
  skip "P10 (WIREGUARD_PRIVATE_KEY not set)"
else
  dc --profile allow up -d >/dev/null 2>&1 || true
  # Healthy means SAS's own DNS and public IP check got through the allowlist.
  HEALTHY=0
  for _ in $(seq 1 60); do
    docker exec canary_allow curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8000/health 2>/dev/null \
      && { HEALTHY=1; break; }
    sleep 2
  done
  LISTED=0; UNLISTED=0
  docker exec canary_allow curl -sk -o /dev/null --max-time 5 https://1.1.1.1 && LISTED=1
  docker exec canary_allow curl -sk -o /dev/null --max-time 5 https://9.9.9.9 && UNLISTED=1
  docker exec canary_allow curl -s -o /dev/null --max-time 5 http://1.1.1.1 && UNLISTED=1
  reach_udp canary_allow && UNLISTED=1
  if [ "$HEALTHY" = 1 ] && [ "$LISTED" = 1 ] && [ "$UNLISTED" = 0 ]; then
    pass "P10 allowlist: SAS healthy, 1.1.1.1:443 open, other hosts, ports and DNS blocked"
  else
    fail "P10 allowlist: healthy=$HEALTHY listed=$LISTED unlisted_reached=$UNLISTED"
  fi
  dc --profile allow down -v >/dev/null 2>&1 || true
fi

############################################################
# Phase RETRY: start while DNS is down -> P11
############################################################
echo; echo "== phase retry (P11) =="
if [ -z "${WIREGUARD_PRIVATE_KEY:-}" ]; then
  skip "P11 (WIREGUARD_PRIVATE_KEY not set)"
else
  dc --profile retry up -d retry_ns >/dev/null 2>&1 || true
  NS_PID=$(pid_of retry_ns)
  # Reject DNS before SAS starts, as on a host whose network is not up yet.
  in_ns "$NS_PID" nft -f - <<'NFT'
table inet p11_no_dns {
  chain out { type filter hook output priority -200; udp dport 53 reject; tcp dport 53 reject; }
}
NFT
  dc --profile retry up -d >/dev/null 2>&1 || true
  sleep 12
  HEALTHY_WHILE_DOWN=0; SEALED=0; RECOVERED=0
  docker exec canary_retry curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8000/health 2>/dev/null \
    && HEALTHY_WHILE_DOWN=1
  sealed canary_retry && SEALED=1
  in_ns "$NS_PID" nft delete table inet p11_no_dns
  for _ in $(seq 1 45); do
    sleep 2
    docker exec canary_retry curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8000/health 2>/dev/null \
      && { RECOVERED=1; break; }
  done
  if [ "$HEALTHY_WHILE_DOWN" = 0 ] && [ "$SEALED" = 1 ] && [ "$RECOVERED" = 1 ]; then
    pass "P11 failed start: sealed while DNS was down, healthy on its own once it came back"
  else
    fail "P11 failed start: healthy_while_down=$HEALTHY_WHILE_DOWN sealed=$SEALED recovered=$RECOVERED"
  fi
  dc --profile retry down -v >/dev/null 2>&1 || true
fi

############################################################
echo
echo "== result: ${PASS} PASS / ${FAIL} FAIL / ${SKIP} SKIP =="
printf '  %s\n' "${RESULTS[@]}"
[ "$FAIL" -eq 0 ]
