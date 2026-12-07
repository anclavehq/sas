<h1 align="center"><img src="docs/assets/logo.svg" alt="SAS" width="268"></h1>

<p align="center">
  A WireGuard gateway for Docker that leaks nothing when the tunnel is down.<br>
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/project/benchmarks.md">Benchmarks</a> ·
  <a href="docs/project/security.md">Security</a>
</p>

Put your containers behind SAS and their traffic leaves through your VPN, or not at all. *Sas* is French for airlock: the container starts sealed and opens only once the tunnel is up and verified. It reads the same variables and serves the same control API as [Gluetun](https://github.com/qdm12/gluetun), for NordVPN over WireGuard.

## SAS and Gluetun side by side

| | SAS | Gluetun |
|---|---|---|
| Image size | 0.8 MB | 58.7 MB |
| Memory at rest | 0.7 MB | 56 to 85 MB |
| Start to first packet through the tunnel | 0.7 s | 2.0 s |
| Threads | 1 | 13 to 14 |
| Files in the image | 1 | about 1,600 |
| Shell in the image | No | Yes |

Both ran on the same UGREEN NAS (arm64), with the same NordLynx key and server country. Gluetun does much more than SAS. It supports OpenVPN, dozens of providers and built-in proxies, while SAS only runs kernel WireGuard, with NordVPN or from wg-quick files. The [benchmarks](docs/project/benchmarks.md) page gives the method.

## Scope

SAS only runs kernel WireGuard, behind a kill switch you can check yourself. It picks NordVPN servers by country, and runs ProtonVPN or any other provider from the [wg-quick files](docs/configure/servers.md#wg-quick-files) they let you download. It has no OpenVPN, no HTTP or Shadowsocks proxy and no DNS over TLS. Each of these would add code to audit and memory to every instance. If you need one of them, use Gluetun.

Its small footprint suits entry-level NAS boxes, single-board computers such as a Raspberry Pi, and clusters that run one gateway per application. [`tests/verify.sh`](tests/verify.sh) checks the kill switch, rotation and failover on a real host, so you can run it on your own machine.

## Features

- **Sealed from the first instruction:** traffic is dropped before the configuration is even read, and stays dropped through reconnects and server changes.
- **Gluetun drop-in:** same environment variables and control server, so an existing compose file keeps working.
- **Heals itself:** reconnects a dead tunnel, moves to another server when one fails, rotates on demand in 0.2 s.
- **Tiny:** a 0.8 MB image, about 730 kB of memory and one thread.
- **Nothing else inside:** one static binary on an empty image, talking to the kernel directly. No shell, no `ip`, `wg` or `nft`.

## Quickstart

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
WIREGUARD_PRIVATE_KEY=<your NordLynx key> docker compose up -d
docker compose exec app curl -s https://ipinfo.io/ip
```

The second command prints a NordVPN address. See the [quickstart](docs/start/quickstart.md) to get a NordLynx key and check that nothing leaks.

## License

SAS is free software under the [MIT license](LICENSE).
