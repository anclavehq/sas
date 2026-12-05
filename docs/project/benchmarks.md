---
title: Benchmarks
description: Image size, memory, CPU and speed of SAS against Gluetun and against its previous version.
---

## Against Gluetun

| | SAS | Gluetun |
|---|---|---|
| Image size | 787 kB | 58.7 MB |
| Memory (RSS) at rest | 724 to 728 kB | 55.7 to 85.1 MB |
| Start to first packet through the tunnel | 0.69 to 0.82 s | 1.95 to 2.03 s |
| Threads | 1 | 13 to 14 |
| Files in the image | 1 | about 1,600 |
| Shell in the image | No | Yes |

Method:

- Machine: UGREEN DH2300 NAS, arm64, Linux 6.1, Docker 29.4.
- Gluetun: `qmcgaw/gluetun:latest` of 5 December 2026 (`sha256:80faf355d044`).
- Both use NordVPN over WireGuard with the same key and `SERVER_COUNTRIES=Netherlands`. Each image was started three times, one after the other.
- Start time: from `docker run` until `curl https://1.1.1.1` succeeds from a container sharing the network of the gateway, polled every 0.1 s.
- Memory and threads: `VmRSS` and `Threads` from `/proc/<pid>/status`, 30 seconds after the first packet.
- Files: regular files in `docker export`, without the 6 that Docker adds to every container.

Gluetun does much more than SAS. It supports OpenVPN, dozens of providers, DNS over TLS and HTTP and Shadowsocks proxies. Part of its size and memory pays for these features.

## Against the previous version

SAS was rewritten from a Tokio-based Rust program into a single-threaded binary with no C library. The figures below compare the two on the same machine.

| | Previous version | SAS |
|---|---|---|
| Image size | 23.9 MB | 1.3 MB |
| Memory (RSS) | about 2.7 MB | about 740 kB |
| Threads | 8 | 1 |
| CPU when idle, ticks per minute | 7 to 9 | 0 to 1 |
| `/health` requests per second | 23,000 to 32,000 | 50,000 to 66,000 |
| Server rotation | 1 to 1.4 s | 0.2 s |
| Start to healthy tunnel | about 2.3 s | about 2.3 s |

These figures were taken on an earlier build. The current image measures 787 kB on the NAS used above.

### Method

- Machine: Docker Desktop on Apple Silicon, `linux/arm64` images, tunnel to a self-hosted WireGuard server.
- Memory: `VmRSS` from `/proc/1/status` after start.
- Idle CPU: `utime` + `stime` of the process over 60 seconds, tunnel up.
- `/health`: ApacheBench, 5,000 requests with 8 concurrent connections, from a container sharing the network of SAS.
- Rotation: from `POST /v1/vpn/rotate` to `/v1/vpn/status` reporting the new server as running.

The tunnel itself runs in the kernel, so throughput depends on the server and the link, not on SAS. A test against a NordVPN server in Amsterdam measured 22 to 29 MB/s.

The `linux/amd64` image was only run under emulation, so its figures are not listed.
