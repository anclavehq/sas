---
title: Environment variables
description: Every variable SAS reads, with its default.
---

SAS reads its whole configuration from environment variables, with the names Gluetun uses. An invalid value stops SAS at start with an error in the logs, and the firewall stays closed. The tuning variables are the exception: an invalid value falls back to the default.

## Required

| Variable | Meaning |
|---|---|
| `WIREGUARD_PRIVATE_KEY` | Your NordLynx private key, base64. Not needed with `WIREGUARD_CONF_DIR`, whose files carry their own |

Plus a server: `SERVER_COUNTRIES`, `WIREGUARD_CONF_DIR`, `WIREGUARD_SERVERS_FILE`, or `VPN_ENDPOINT_IP` with `WIREGUARD_PUBLIC_KEY`. See [Choosing servers](servers.md).

## Tunnel

| Variable | Default | Meaning |
|---|---|---|
| `SERVER_COUNTRIES` | | Country to pick a server in. Only the first one is used |
| `WIREGUARD_CONF_DIR` | | Directory of wg-quick `.conf` files, one server each |
| `WIREGUARD_SERVERS_FILE` | | Path to a JSON list of servers |
| `VPN_ENDPOINT_IP` | | Address of a single server |
| `WIREGUARD_PUBLIC_KEY` | | Public key of that server |
| `WIREGUARD_PRESHARED_KEY` | | Preshared key, base64 |
| `VPN_ENDPOINT_PORT` | `51820` | Server port. A servers file entry or a wg-quick file sets its own |
| `WIREGUARD_ADDRESSES` | `10.5.0.2/32` | Address of the tunnel interface, IPv4. With `WIREGUARD_CONF_DIR`, the files' `Address` |
| `WIREGUARD_MTU` | `1420` | MTU of the tunnel interface, from 576 to 65535 |
| `DNS_ADDRESS` | `1.1.1.1` | DNS server, reached through the tunnel. With `WIREGUARD_CONF_DIR`, the files' `DNS` |
| `VPN_SERVICE_PROVIDER` | `nordvpn` | `nordvpn` for `SERVER_COUNTRIES`. `protonvpn` requires `WIREGUARD_CONF_DIR`. Not checked with the other modes |
| `VPN_TYPE` | `wireguard` | Only `wireguard` is accepted |

## Firewall

Lists are comma-separated. Each holds at most 32 entries, except `FIREWALL_OUTBOUND_ALLOWLIST`, which holds 16.

| Variable | Meaning |
|---|---|
| `FIREWALL_INPUT_PORTS` | Ports reachable from your network, TCP and UDP, but not from the tunnel. The control server port is always added |
| `FIREWALL_VPN_INPUT_PORTS` | Ports reachable from the tunnel only, TCP and UDP. Every other port is closed to the tunnel |
| `FIREWALL_OUTBOUND_SUBNETS` | IPv4 subnets reached directly instead of through the tunnel, such as your LAN |
| `FIREWALL_OUTBOUND_ALLOWLIST` | The only destinations reachable through the tunnel. Empty by default, which allows any |

To reach a service of a container behind SAS, publish its port on the `sas` service and list it in `FIREWALL_INPUT_PORTS`:

```yaml
sas:
  ports: ["8080:8080"]
  environment:
    FIREWALL_INPUT_PORTS: 8080
```

### Restricting what leaves through the tunnel

By default a container behind SAS can reach any address through the tunnel. `FIREWALL_OUTBOUND_ALLOWLIST` limits it to a list of destinations. Use it for code you do not fully trust, such as a bot, a scraper or an AI agent. Each entry is an IPv4 address or network, with an optional port. Without a port, every port of that address is allowed. With one, TCP and UDP to that port are allowed.

```yaml
sas:
  environment:
    FIREWALL_OUTBOUND_ALLOWLIST: 1.1.1.1:53, 203.0.113.0/24:443, 198.51.100.7
```

Name resolution is a destination too: list your DNS server on port 53, as `1.1.1.1:53` above, or the containers cannot resolve names. Entries are IPv4 addresses, so a service whose addresses change needs its whole network listed.

SAS still reaches the public IP check, its DNS server and the NordVPN API, because it marks its own connections and the allowlist lets them through. Setting that mark needs `NET_ADMIN`, which the containers sharing the network of SAS do not have.

`FIREWALL_OUTBOUND_SUBNETS` is not affected: those subnets stay reachable outside the tunnel.

## Control server

| Variable | Default | Meaning |
|---|---|---|
| `HTTP_CONTROL_SERVER_ADDRESS` | `:8000` | Address of the [control server](../reference/control-server.md): `:port` or `ipv4:port` |

## Tuning

Durations are in seconds.

| Variable | Default | Meaning |
|---|---|---|
| `HEALTHCHECK_INTERVAL` | `15` | Time between two tunnel checks |
| `HANDSHAKE_STALE_SECONDS` | `180` | Age past which the last WireGuard handshake counts as dead. WireGuard drops the session keys at 180 s |
| `RECONNECT_FAIL_THRESHOLD` | `3` | Failed checks before reconnecting |
| `FAILOVER_ENABLED` | `true` | Switch server after repeated failed reconnects |
| `FAILOVER_THRESHOLD` | `4` | Failed reconnects before switching server |
| `FAILOVER_BAD_TTL` | `3600` | How long a failed server is avoided |
| `ROTATION_INTERVAL_SECONDS` | `0` | Switch server on a schedule. `0` turns it off |
| `ROTATION_MAX_BYTES` | `0` | Switch server once this many bytes have gone through the current one, both directions counted. `0` turns it off |
| `PUBLIC_IP_TTL` | `300` | How long the public address is cached |
| `LOG_LEVEL` | `info` | `error`, `warn`, `info` or `debug` |
