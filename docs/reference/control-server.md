---
title: Control server
description: The HTTP API to read the tunnel state and switch servers.
---

SAS serves a small HTTP API on port `8000`, with the same routes as Gluetun's control server. Change the address with `HTTP_CONTROL_SERVER_ADDRESS`.

The API has no authentication. Do not publish its port beyond your machine: keep it inside the Docker network, or publish it on `127.0.0.1` only (`127.0.0.1:8000:8000`).

## Routes

| Route | Answer |
|---|---|
| `GET /health` | `200` when the tunnel is up and the public address is known, `503` otherwise |
| `GET /v1/publicip/ip` | The public address and its location. `503` while it is unknown |
| `GET /v1/vpn/status` | `running` or `stopped`, and the server address |
| `GET /v1/openvpn/status` | Same as `/v1/vpn/status`, for Gluetun clients |
| `GET /version` | The SAS version |
| `GET /metrics` | Tunnel state and counters in the Prometheus text format |
| `POST /v1/vpn/rotate` | Switch to another server now. Answers `204` |

`HEAD` works wherever `GET` does.

## Examples

```sh
curl -s http://127.0.0.1:8000/v1/publicip/ip
```

```json
{"public_ip":"186.247.161.84","region":"North Holland","country":"NL","city":"Amsterdam"}
```

```sh
curl -s http://127.0.0.1:8000/v1/vpn/status
```

```json
{"endpoint":"186.247.161.82","status":"running"}
```

## Rotation

`POST /v1/vpn/rotate` switches server in about 0.2 seconds. SAS ignores the request while it is starting, while the tunnel is down, and for 10 seconds after a switch. With a single pinned server there is nothing to switch to.

A rotation request sent by a web page is refused with `403`: SAS rejects any request that carries an `Origin` header, so a site open in your browser cannot switch your server.

## Metrics

`GET /metrics` answers in the Prometheus text format:

| Metric | Type | Meaning |
|---|---|---|
| `sas_tunnel_up` | gauge | `1` when `/health` answers `200` |
| `sas_received_bytes_total` | counter | Bytes received through the tunnel from the current server |
| `sas_sent_bytes_total` | counter | Bytes sent through the tunnel to the current server |
| `sas_last_handshake_timestamp_seconds` | gauge | Unix time of the last WireGuard handshake. Absent before the first one |
| `sas_reconnects_total` | counter | Reconnects to the same server after the tunnel went down |
| `sas_rotations_total` | counter | Server switches by rotation, on schedule or on request |
| `sas_failovers_total` | counter | Server switches because the current server stopped answering |
| `sas_info` | gauge | Always `1`, with the SAS version and the server address as labels |

SAS reads the traffic and handshake figures from the kernel at each tunnel check, so they can be up to `HEALTHCHECK_INTERVAL` seconds old. The byte counters start again from zero when SAS reconnects or switches server. Prometheus handles that as a counter reset.

A Prometheus job that scrapes SAS from the same Docker network:

```yaml
scrape_configs:
  - job_name: sas
    static_configs:
      - targets: ["sas:8000"]
```

## Health check

The image has a Docker health check that calls `/health` every 15 seconds. Use it to start other containers once the tunnel is ready:

```yaml
app:
  network_mode: service:sas
  depends_on:
    sas:
      condition: service_healthy
```
