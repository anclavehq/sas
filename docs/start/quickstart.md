---
title: Quickstart
description: Run SAS with Docker Compose, route a container through it and check that nothing leaks.
---

By the end of this page a container sends its traffic through NordVPN, and you have checked that it cannot reach the internet any other way. You need Docker with Compose and a NordVPN subscription. For ProtonVPN or another provider, set up SAS from the [wg-quick files](../configure/servers.md#wg-quick-files) of your account instead of steps 1 and 2. Steps 3 and 4 stay the same.

## 1. Get a NordLynx key

SAS needs the WireGuard private key of your NordVPN account, called a NordLynx key. The procedure is the same as for Gluetun: follow the [Gluetun NordVPN guide](https://github.com/qdm12/gluetun-wiki/blob/main/setup/providers/nordvpn.md).

Keep the key out of the compose file. Put it in a `.env` file next to it, readable only by you:

```sh
echo 'WIREGUARD_PRIVATE_KEY=<your NordLynx key>' > .env
chmod 600 .env
```

## 2. Start SAS

```yaml
services:
  sas:
    image: ghcr.io/anclavehq/sas:latest
    cap_add: [NET_ADMIN]
    sysctls: [net.ipv4.conf.all.src_valid_mark=1]
    environment:
      WIREGUARD_PRIVATE_KEY: ${WIREGUARD_PRIVATE_KEY}
      SERVER_COUNTRIES: Netherlands

  app:
    image: nicolaka/netshoot
    network_mode: service:sas
    depends_on:
      sas:
        condition: service_healthy
    command: sleep infinity
```

```sh
docker compose up -d
```

`network_mode: service:sas` puts `app` in the network of SAS: it has no other way out. `depends_on` holds `app` back until the tunnel is up. Any container can join the same way.

The image is published for `linux/amd64` and `linux/arm64`. To build it yourself instead, replace `image:` with `build: https://github.com/anclavehq/sas.git`.

SAS needs `NET_ADMIN` to create the WireGuard interface and the firewall. It does not need `/dev/net/tun`.

## 3. Check the tunnel

The tunnel is up in about 3 seconds, and Docker shows SAS as `healthy` a few seconds later:

```sh
docker compose ps sas
```

The `app` container now leaves through NordVPN:

```sh
docker compose exec app curl -s https://ipinfo.io/json
```

The address and city are NordVPN's, not yours.

## 4. Check that nothing leaks

Try to go around the tunnel through the container's own network card:

```sh
docker compose exec app curl -s --max-time 5 --interface eth0 http://1.1.1.1 || echo blocked
```

It prints `blocked`. IPv6 is blocked too:

```sh
docker compose exec app curl -s --max-time 5 -6 https://ipv6.google.com || echo blocked
```

Bring the tunnel down by hand and try again at once:

```sh
docker run --rm --network container:$(docker compose ps -q sas) --cap-add NET_ADMIN nicolaka/netshoot ip link set wg0 down
docker compose exec app curl -s --max-time 5 https://ipinfo.io/ip || echo blocked
```

It prints `blocked`: while the tunnel is down, requests fail instead of going out in clear. SAS rebuilds the tunnel after 3 failed checks, within a minute by default (`RECONNECT_FAIL_THRESHOLD` and `HEALTHCHECK_INTERVAL`). [Security](../project/security.md) explains why nothing gets through.

## Next steps

- Pick servers another way: [Choosing servers](../configure/servers.md).
- Reach a service of `app` from your network: `FIREWALL_INPUT_PORTS` in [Environment variables](../configure/environment.md).
- Switch servers from a script: [Control server](../reference/control-server.md).
