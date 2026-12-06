---
title: Security
description: How the kill switch keeps traffic inside the tunnel, and how it is tested.
---

SAS exists for one promise: traffic from the containers behind it leaves through the tunnel, or does not leave at all. This page explains how the firewall keeps that promise at every step, and what it does not cover.

## The firewall at each step

SAS writes the firewall straight to the kernel, in one transaction per change. A change applies whole or not at all, so there is never a moment without the blocking rules.

1. **Start.** Before reading its configuration, SAS blocks everything in and out, except loopback and the replies to connections it allowed. These rules are never removed.
2. **Finding a server.** In country mode, SAS opens DNS to the resolver, then HTTPS to the NordVPN API's addresses only. The other modes skip this step.
3. **Tunnel up.** SAS allows the chosen server's address and port, and nothing else, before pointing the tunnel at it. Then traffic may leave through the tunnel interface, and only through it. The hole from step 2 is closed in the same transaction, on success and on every error.
4. **Reconnects and server changes.** Each change replaces the rules in one transaction. If it fails, SAS falls back to the rules of step 1.

Your own exceptions come on top: the ports in `FIREWALL_INPUT_PORTS` and the subnets in `FIREWALL_OUTBOUND_SUBNETS`. See [Environment variables](../configure/environment.md).

From the tunnel, SAS lets in the replies to its own connections and the ports in `FIREWALL_VPN_INPUT_PORTS`, and nothing else. `FIREWALL_INPUT_PORTS`, `FIREWALL_OUTBOUND_SUBNETS` and the control server port only apply to traffic from the other interfaces. The VPN server and its other clients cannot reach the control server or the services of the containers behind SAS.

## What else is protected

- **IPv6:** dropped in both directions, including the kernel's own neighbour and router messages.
- **DNS:** goes through the tunnel to `DNS_ADDRESS`. Nothing reaches the resolver of the Docker host once the tunnel is up.
- **The private key:** read from the environment and never logged. The buffer that carries it to the kernel is wiped after each use.
- **The control server:** a web page cannot switch your server, because requests with an `Origin` header are refused. It has no authentication, so keep its port private.
- **Failure:** an invalid configuration, a lost tunnel or a crash all leave the firewall closed. A crashed SAS leaves its rules in place, and a restarted one applies them again first. When the configuration is valid but the start fails, for instance because the network is not ready yet, SAS keeps the firewall closed and tries again after 2 seconds, then 4, 8 and so on, up to once a minute.

## What SAS does not cover

- **The first milliseconds.** Docker sets up the container's network before SAS runs, and SAS closes the firewall about 20 ms later. In that window the kernel may announce the container's own address on the local network. A container that joins SAS and starts in that window could also send traffic out. Make it wait with `depends_on` and `condition: service_healthy`, as shown in [Control server](../reference/control-server.md#health-check).
- **Pods on Kubernetes.** Containers of a pod can start before SAS has closed the firewall, unless SAS runs as a native sidecar with a startup probe, as described in [Kubernetes](../start/kubernetes.md).
- **ARP.** The container still resolves the address of the Docker gateway on the local network. ARP does not leave that network.

## Tests

`tests/verify.sh` checks eleven properties against a running container:

| | Property |
|---|---|
| P1 | No traffic leaves before the tunnel is up: TCP over IPv4 and IPv6, and UDP |
| P2 | Traffic leaves through the VPN, not through the host |
| P3 | Taking the tunnel down leaks nothing, then SAS reconnects |
| P4 | No plain DNS on the Docker network |
| P5 | An invalid configuration stays unhealthy, with no public address |
| P6 | Killing SAS leaks nothing, and the block is back on restart |
| P7 | The hole used to find a server is fully closed once the tunnel is up |
| P8 | `POST /v1/vpn/rotate` moves to another server and traffic comes back |
| P9 | A dead server triggers a switch to another one, with nothing sent in clear meanwhile |
| P10 | With `FIREWALL_OUTBOUND_ALLOWLIST`, only the listed destinations are reachable, and SAS stays healthy |
| P11 | A start that fails because DNS is down stays sealed, then succeeds on its own once DNS is back |

```sh
sudo ./tests/verify.sh                                          # P1, P5 and P6, no key needed
sudo WIREGUARD_PRIVATE_KEY=<your NordLynx key> ./tests/verify.sh  # all eleven
```

It runs on a Linux host as root and needs a Docker daemon with IPv6 networks, plus `docker`, `jq`, `nsenter`, `ip`, `nft`, `tcpdump`, `timeout` and `curl`.

`tests/tunnel-input.sh` connects to SAS through a local WireGuard peer. It checks that only `FIREWALL_VPN_INPUT_PORTS` can be reached from the tunnel, and that the control server and `FIREWALL_INPUT_PORTS` can be reached from the Docker network only.

`tests/tls.sh` checks that the HTTPS client accepts valid certificates and refuses expired, self-signed and mismatched ones.

The kill switch, route and WireGuard encoders are also checked against the kernel. These tests are marked `#[ignore]` and run in a Linux container with `NET_ADMIN` and `nftables`, `iproute2`, `wireguard-tools` and `iputils-ping` installed:

```sh
cargo test -- --ignored --test-threads=1
```
