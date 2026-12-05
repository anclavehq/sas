---
title: Choosing servers
description: Let NordVPN pick a server in a country, pin one server, or give SAS your own list.
---

SAS picks its server in one of three ways. When several are configured, the first one in this order wins: a servers file, then a pinned server, then a country.

| Mode | Set | Switches server |
|---|---|---|
| By country | `SERVER_COUNTRIES` | Yes |
| Your own list | `WIREGUARD_SERVERS_FILE` | Yes |
| One server | `VPN_ENDPOINT_IP` and `WIREGUARD_PUBLIC_KEY` | No |

"Switches server" covers failover, periodic rotation and `POST /v1/vpn/rotate`.

## By country

```yaml
SERVER_COUNTRIES: Netherlands
```

At start, SAS asks the NordVPN API for the recommended WireGuard server in that country. Only the first country of a comma-separated list is used.

To reach the API before the tunnel exists, SAS opens a narrow hole in the firewall: DNS, then HTTPS to the API's addresses only. The hole closes as soon as the server is chosen, whatever happens next.

## Your own list

```yaml
WIREGUARD_SERVERS_FILE: /servers.json
volumes:
  - ./servers.json:/servers.json:ro
```

```json
{
  "servers": [
    { "endpoint_ip": "198.51.100.7", "public_key": "<base64 key>", "name": "nl-1" },
    { "endpoint_ip": "198.51.100.8", "public_key": "<base64 key>", "endpoint_port": 51820 }
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `endpoint_ip` | Yes | IPv4 address of the server |
| `public_key` | Yes | The server's WireGuard public key, base64 |
| `endpoint_port` | No | Defaults to `VPN_ENDPOINT_PORT` |
| `preshared_key` | No | WireGuard preshared key, base64 |
| `name` | No | A label for you, ignored by SAS |

SAS picks a server at random and moves to another one from the list when it fails or rotates. The file holds at most 32 servers and 16 KiB. No call to the NordVPN API is made.

## One server

```yaml
VPN_ENDPOINT_IP: 198.51.100.7
WIREGUARD_PUBLIC_KEY: <base64 key>
```

SAS connects to this server only. If it fails, SAS keeps reconnecting to it.

This mode also works with any WireGuard server, not only NordVPN's.

## Failover and rotation

When the tunnel stays down, SAS reconnects to the same server. After `FAILOVER_THRESHOLD` failed reconnects (4 by default), it switches to another server and avoids the failed one for `FAILOVER_BAD_TTL` seconds (one hour by default).

To change server on a schedule, set `ROTATION_INTERVAL_SECONDS`. To change it after a volume of traffic, set `ROTATION_MAX_BYTES`. SAS checks the volume at each tunnel check, every `HEALTHCHECK_INTERVAL` seconds, so a server can carry a little more than the limit. To change it now, call `POST /v1/vpn/rotate` on the [control server](../reference/control-server.md).
