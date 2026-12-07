---
title: Moving from Gluetun
description: What carries over from a Gluetun setup and what SAS does not do.
---

SAS covers one Gluetun use: NordVPN over WireGuard, with a kill switch. If that is your setup, swap the image and keep the rest of the compose file. A ProtonVPN setup works too, from [wg-quick files](../configure/servers.md#wg-quick-files) instead of `SERVER_COUNTRIES`.

## What carries over

- The [environment variables](../configure/environment.md) SAS knows have Gluetun's names and meanings. SAS ignores the others.
- The [control server](../reference/control-server.md) answers on the same port with the same routes for the public address and the tunnel status.
- Other containers join with `network_mode: service:<name>`, as with Gluetun.

## What SAS does not do

- Selection by country for providers other than NordVPN. ProtonVPN and other providers work from their wg-quick files, with failover between them: see [wg-quick files](../configure/servers.md#wg-quick-files).
- OpenVPN.
- IPv6. All IPv6 traffic is dropped.
- More than one country in `SERVER_COUNTRIES`: only the first is used.
- The HTTP proxy, the Shadowsocks server, port forwarding and the control server's authentication.

## What changes

- SAS does not need `/dev/net/tun`. It needs `NET_ADMIN` and the `net.ipv4.conf.all.src_valid_mark=1` sysctl.
- An invalid variable stops SAS at start. The firewall stays closed, so nothing leaks while you fix it.
- `POST /v1/vpn/rotate` switches server on demand.
