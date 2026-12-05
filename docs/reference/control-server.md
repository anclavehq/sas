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

## Health check

The image has a Docker health check that calls `/health` every 15 seconds. Use it to start other containers once the tunnel is ready:

```yaml
app:
  network_mode: service:sas
  depends_on:
    sas:
      condition: service_healthy
```
